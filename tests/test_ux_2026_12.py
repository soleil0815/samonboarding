"""Usability review 2026-12: labels and dialogs in index.html, contrast of the colour tokens, the closed mobile sidebar,
translatable diagnose hints and the translator that leaves AD data in placeholders alone (server side)."""

import re
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path

import _paths

from samonboarding import i18n

WEB = Path(_paths.ROOT) / "samonboarding" / "web"
HTML = (WEB / "index.html").read_text(encoding="utf-8")
JS = (WEB / "app.js").read_text(encoding="utf-8")
FIELDS = {"input", "select", "textarea"}
VOID = {"input", "br", "hr", "img", "meta", "link", "use", "path", "rect", "circle"}


class _Page(HTMLParser):
    """Labels (with their fields), ids, aria-labelledby references and dialogs of the page."""

    def __init__(self):
        super().__init__()
        self.ids, self.labelledby, self.labels, self.dialogs, self.inputs = set(), set(), [], [], []
        self._open = []  # labels currently open

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        for ref in (a.get("aria-labelledby") or "").split():
            self.labelledby.add(ref)
        if "modal-backdrop" in (a.get("class") or "").split():
            self.dialogs.append(a)
        if tag in FIELDS:
            self.inputs.append(a)
            for label in self._open:
                label["fields"] += 1
        if tag == "label":
            entry = dict(a, fields=0, line=self.getpos()[0])
            self.labels.append(entry)
            self._open.append(entry)

    def handle_endtag(self, tag):
        if tag == "label" and self._open:
            self._open.pop()


PAGE = _Page()
PAGE.feed(HTML)


def _lum(hexcolor):
    channels = [int(hexcolor[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(a, b):
    la, lb = _lum(a), _lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def _tokens(selector):
    block = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", HTML).group(1)
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", block))


class LabelTests(unittest.TestCase):
    def test_every_label_names_a_field(self):
        """A label points to its field (for=id), contains it, or names a group via aria-labelledby."""
        loose = []
        for label in PAGE.labels:
            if label.get("for"):
                self.assertIn(label["for"], PAGE.ids, f"line {label['line']}: for={label['for']} has no element")
            elif not label["fields"] and label.get("id") not in PAGE.labelledby:
                loose.append(label["line"])
        self.assertEqual(loose, [], "labels without a field (lines)")

    def test_fields_of_the_reviewed_forms_have_a_name(self):
        named = {lab["for"] for lab in PAGE.labels if lab.get("for")}
        for field in [
            "hire-template", "hire-fn", "hire-ln", "hire-mail", "smtp-displayname", "smtp-host", "smtp-port",
            "smtp-user", "smtp-pass", "smtp-from", "smtp-cc", "smtp-tls", "tpl-name", "tpl-naming", "tpl-ou",
            "tpl-ou-select", "tpl-mail-mode", "tpl-pwd-mode", "tpl-static-pwd", "tpl-city", "tpl-country",
            "tpl-manager", "tpl-profile", "tpl-notes", "pwdreset-mode", "pwdreset-new", "pwdreset-confirm",
            "move-target-ou", "ex-server", "ex-port", "ex-auth", "ex-db", "ex-dc", "off-cfg-target", "del-cfg-ou",
            "del-profile-roots", "del-redir-roots", "del-home-roots", "del-profile-suffixes",
        ]:  # fmt: skip
            self.assertIn(field, named, field)

    def test_switches_have_a_name_and_a_focus_ring(self):
        switches = [a for a in PAGE.inputs if "sr-only" in (a.get("class") or "")]
        self.assertEqual(len(switches), 5)
        for a in switches:
            self.assertIn(a.get("aria-labelledby"), PAGE.ids, a.get("id"))
            self.assertIn("switch-input", a["class"])
        self.assertIn(".switch-input:focus-visible + .switch-track { outline: 2px solid var(--accent)", HTML)
        self.assertEqual(HTML.count('class="switch-track '), 5)

    def test_row_checkboxes_are_named(self):
        self.assertEqual(JS.count('aria-label="${esc(u.name || u.sam)} auswählen"'), 2)
        self.assertEqual(i18n.tr("Neu auswählen", "en"), "Select Neu")

    def test_options_carry_translate_no_themselves(self):
        """A <span> inside an <option> is dropped by the parser: AD data marks the option instead."""
        self.assertIsNone(re.search(r"<option[^>]*>\$\{nt\(", JS))
        self.assertNotIn("  (vorher)'", JS)


class DialogTests(unittest.TestCase):
    def test_dialogs_are_marked_up(self):
        self.assertEqual(len(PAGE.dialogs), 9)  # plus the quick search (role on its panel)
        for d in PAGE.dialogs:
            self.assertEqual(d.get("role"), "dialog", d.get("id"))
            self.assertEqual(d.get("aria-modal"), "true", d.get("id"))
            self.assertIn(d.get("aria-labelledby"), PAGE.ids, d.get("id"))

    def test_dialogs_use_the_shared_helper(self):
        for name in ("move-user-modal", "user-groups-modal", "pwdreset-modal", "result-modal", "reports-delete-modal",
                     "privacy-modal", "news-modal", "restore-modal", "template-modal", "palette"):  # fmt: skip
            self.assertRegex(JS, r"openModal\('" + name + "'", name)
        self.assertNotRegex(JS, r"getElementById\('[\w-]+-modal'\)\.classList\.(remove|add)\('hidden'\)")
        self.assertNotIn("hideElement('", HTML)
        # the window with the one-time password closes only with its button
        self.assertIn("'result-modal': null", JS)


class ContrastTests(unittest.TestCase):
    def test_white_text_on_filled_buttons(self):
        for selector in (":root", ':root[data-theme="dark"]'):
            t = _tokens(selector)
            for name in ("accent-btn", "accent-btn-hover"):
                self.assertGreaterEqual(_contrast("#ffffff", t[name]), 4.5, f"{selector} --{name}")
        self.assertIn(".btn-primary { color: #fff; background: var(--accent-btn);", HTML)

    def test_small_grey_text_in_the_light_theme(self):
        """Menu group headings, the shortcut hint "Strg K" (on the search field) - at least 4.5:1."""
        light = _tokens(":root")
        for ground in ("sidebar", "search-bg", "search-hover", "surface"):
            self.assertGreaterEqual(_contrast(light["text-5"], light[ground]), 4.5, ground)
        self.assertIn('class="px-4 py-2.5 bg-rose-600 hover:bg-rose-700 rounded-xl', HTML)  # rep-del-label

    def test_closed_sidebar_is_out_of_the_tab_order(self):
        mobile = HTML[HTML.index("@media (max-width: 1023px)") :][:2000]
        self.assertIn(".sidebar:not(.is-open) { visibility: hidden;", mobile)


class TranslationTests(unittest.TestCase):
    def test_data_in_placeholders_stays(self):
        self.assertEqual(i18n.tr("Template „Neu“ wirklich löschen?", "en"), "Really delete the template “Neu”?")
        self.assertIn("(Benutzer)", i18n.tr("Das Konto von Neu (Benutzer) wurde endgültig gelöscht.", "en"))
        self.assertEqual(
            i18n.tr("NICHT offgeboardet:\n- Neu: Benutzer im AD nicht gefunden.", "en"),
            "NOT offboarded:\n- Neu: User not found in AD.",
        )
        # fixed texts of the program in placeholders are translated
        self.assertEqual(
            i18n.tr("Geschützt: Mitglied von „Domänen-Admins“", "en"), "Protected: Member of “Domain Admins”"
        )
        self.assertTrue(
            i18n.tr("Roamingprofil: Bitte mindestens einen Basispfad angeben.", "en").startswith("Roaming profile:")
        )

    def test_long_texts_are_fast(self):
        began = time.monotonic()
        for text in ("1 Dateien, 2 Ordner, " * 500, "Konto '" + "x' und " * 1500, "1 Dateien, 2 Ordner, " * 47):
            i18n.tr(text, "en")
        self.assertLess(time.monotonic() - began, 1.5)

    def test_new_texts_translated(self):
        for text in (
            "Mit Ihrem Domänenkonto. Die Rechte kommen aus dem AD.",
            "Anmeldename",
            "Wird angelegt …",
            "Bitte eine gültige Absender-Adresse eintragen.",
            "Handbuch wird geladen …",
        ):
            self.assertNotEqual(i18n.tr(text, "en"), text, text)

    def test_formal_address(self):
        """German UI texts use the formal "Sie" (the personal coffee card of the author is deliberately excluded)."""
        visible = re.sub(r"<[^>]+>", " ", HTML.replace("Gefällt dir SAMONBOARDING?", ""))
        self.assertIsNone(re.search(r"\b(du|dein|deine|deinem|deiner|dich|Du)\b", visible))
        self.assertNotIn("Kennwort", re.sub(r"<[^>]+>", " ", HTML))


class DiagnoseHintTests(unittest.TestCase):
    def test_hints_on_screen_are_translatable(self):
        try:
            from samonboarding import diagnose
        except ImportError as e:  # without the installed packages
            self.skipTest(str(e))
        data = {
            "programm": {
                "datenstand": {"daten": 3, "programm": 4},
                "compose": {"datei": "1", "benoetigt": 2},
                "updatePruefung": {
                    "eingeschaltet": True,
                    "ergebnis": "timeout",
                    "neuesteVeroeffentlicht": "9.0.0",
                    "installiert": "1.0.0",
                },
            },
            "datenordner": {"wechselNichtAbgeschlossen": True, "freiGB": 0.5},
            "https": {"tageGueltig": 10},
            "verzeichnis": {"unverschluesseltErlaubt": True},
            "verbindung": {
                "transport": "ldap-sealed-ntlm",
                "fehler": "Zeitüberschreitung",
                "fehlend": 2,
                "verbindenMs": 1500,
                "schutzpruefung": {"ms": 4000},
            },
            "protokoll": {"eintraege": [{"stufe": "ERROR"}]},
            "geschwindigkeit": {
                "anfragen": {
                    "/api/a": {"p95Ms": 4000, "medianMs": 1200, "stepsMedianMs": {"Suche": 2100}},
                    "/api/b": {"p95Ms": 3500, "medianMs": 900},
                }
            },
        }
        hints = diagnose.hints(data) + diagnose.hints({"verbindung": {"transport": "ldap-plain"}})
        self.assertGreaterEqual(len(hints), 17)
        for hint in hints:
            self.assertNotEqual(i18n.tr(hint, "en"), hint, hint)
        self.assertNotIn('<span translate="no">\' + esc(h)', JS)


if __name__ == "__main__":
    unittest.main()
