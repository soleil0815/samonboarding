"""Record of processing activities (Art. 30 GDPR): texts follow the settings, own details are stored, admins only."""

import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from samonboarding import config  # noqa: E402
from samonboarding import processing_record as pr
from samonboarding.exchange import default_exchange_config  # noqa: E402
from samonboarding.models import ProcessingRecordModel  # noqa: E402
from samonboarding.routers import privacy_info  # noqa: E402

ADMIN = {"username": "admin", "role": "Administrator"}
OPERATOR = {"username": "op", "role": "Account Operator"}


def settings(**over):
    return {
        "domain": "firma.local",
        "smtp": dict(config.default_smtp_config, enabled=False),
        "exchange": dict(default_exchange_config, enabled=False),
        "deletion": dict(config.default_deletion_config, enabled=False),
        "selfSigned": False,
        "transport": "ldaps",
        "dcChecked": True,
        "updateCheck": True,
        "version": "9.9.9",
        **over,
    }


def text(part, lang="de"):
    """All texts of a language in one string; fails if a text lacks a language."""
    out = []

    def walk(x):
        if isinstance(x, dict) and set(x) == {"de", "en"}:
            if not (x["de"] and x["en"]):
                raise AssertionError(x)
            out.append(x[lang])
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(part)
    return "\n".join(out)


class DocumentTests(unittest.TestCase):
    def test_all_parts_of_article_30(self):
        doc = pr.document(settings())
        titles = text([s["title"] for s in doc["sections"]])
        for needed in ("Verantwortlicher", "Zwecke", "Betroffene", "Kategorien", "Empfänger", "Drittländer"):
            self.assertIn(needed, titles)
        for needed in ("Löschfristen", "Technische und organisatorische", "Rechtsgrundlage"):
            self.assertIn(needed, titles)
        self.assertIn("firma.local", text(doc))
        self.assertIn("9.9.9", text(doc, "en"))

    def test_every_field_is_printed_exactly_once(self):
        used = [k for s in pr.document(settings())["sections"] for k in s.get("fields", [])]
        self.assertEqual(sorted(used), sorted(pr.KEYS))

    def test_retention_from_the_settings(self):
        with (
            mock.patch.object(config, "AUDIT_RETENTION_DAYS", 77),
            mock.patch.object(config, "LOG_RETENTION_DAYS", 1),
            mock.patch.object(config, "OFFBOARD_RETENTION_DAYS", 0),
            mock.patch.object(config, "SESSION_IDLE_SECONDS", 900),
        ):
            doc = pr.document(settings())
        self.assertIn("77 Tage", text(doc))
        self.assertIn("1 Tag\n", text(doc))
        self.assertIn("unbegrenzt", text(doc))
        self.assertIn("15 Minuten", text(doc))
        self.assertIn("77 days", text(doc, "en"))
        self.assertIn("Unbegrenzt aufbewahrt: Wiederherstellungs-Einträge", text(doc["hints"]))

    def test_no_hints_when_all_is_well(self):
        self.assertEqual(pr.document(settings())["hints"], [])

    def test_mails(self):
        off = text(pr.document(settings()))
        self.assertIn("Benachrichtigungs-Mails sind ausgeschaltet", off)
        smtp = dict(
            config.default_smtp_config,
            enabled=True,
            host="mail.firma.local",
            password="geheim-smtp",  # noqa: S106 - made-up test value
            username="smtp-konto",
            ccRecipients="chef@firma.local",
            notifyPwdReset=True,
            notifyDeletion=False,
        )
        doc = pr.document(settings(smtp=smtp))
        on = text(doc)
        self.assertIn("mail.firma.local", on)
        self.assertIn("CC-Empfänger", on)
        self.assertIn("Passwort-Reset (mit neuem Passwort)", on)
        self.assertNotIn("Löschung,", on)
        self.assertIn("Versand von Mails nur verschlüsselt", on)
        for secret in ("geheim-smtp", "smtp-konto", "chef@firma.local"):
            self.assertNotIn(secret, json.dumps(doc))
        plain = pr.document(settings(smtp=dict(smtp, tlsMode=config.SMTP_UNENCRYPTED)))
        self.assertIn("Versand von Mails: UNVERSCHLÜSSELT", text(plain["sections"]))
        self.assertIn("unverschlüsselt", text(plain["hints"]))

    def test_deletion_exchange_and_file_servers_only_when_used(self):
        off = text(pr.document(settings()))
        self.assertNotIn("endgültig löschen", off)
        self.assertNotIn("Exchange-Server", off)
        self.assertNotIn("Dateiserver", off)
        self.assertNotIn("Laufende Löschungen", off)
        self.assertNotIn("Simulation", off)
        deletion = json.loads(json.dumps(config.default_deletion_config))
        deletion["enabled"] = True
        for key in pr.LOCATIONS:
            deletion[key]["enabled"] = False
        no_folders = text(pr.document(settings(deletion=deletion)))
        self.assertIn("Deaktivierte Konten endgültig löschen", no_folders)
        self.assertNotIn("Dateiserver", no_folders)
        self.assertEqual(no_folders.count("Laufende Löschungen"), 2)
        self.assertIn("erst nach Simulation", no_folders)
        deletion["home"]["enabled"] = True
        exchange = dict(default_exchange_config, enabled=True, server="ex01.firma.local")
        on = text(pr.document(settings(deletion=deletion, exchange=exchange)))
        self.assertIn("Eigene Dateiserver", on)
        self.assertIn("ex01.firma.local", on)

    def test_connections_as_they_are(self):
        plain = pr.document(settings(transport="ldap-plain"))
        self.assertIn("UNVERSCHLÜSSELT", text(plain["sections"]))
        self.assertIn("unverschlüsselt", text(plain["hints"]))
        self.assertIn("mit Kerberos", text(pr.document(settings(transport="ldap-sealed-kerberos"))))
        self.assertIn("mit NTLM", text(pr.document(settings(transport="ldap-sealed"))))
        self.assertIn("nicht geprüft", text(pr.document(settings(dcChecked=False))["hints"]))
        self.assertIn("selbstsigniert", text(pr.document(settings(selfSigned=True))["hints"]))
        self.assertIn("GitHub", text(pr.document(settings())))
        self.assertNotIn("GitHub", text(pr.document(settings(updateCheck=False))))

    def test_real_settings_can_be_read(self):
        self.assertEqual(set(pr._settings()), set(settings()))
        self.assertTrue(pr.document()["sections"])

    def test_transport_names_match_the_ldap_client(self):
        with open(os.path.join(_paths.ROOT, "samonboarding", "ldap_client.py"), encoding="utf-8") as f:
            source = f.read()
        for kind in ("ldaps", "ldap-plain", "ldap-sealed"):
            self.assertIn(f'"{kind}', source)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.file = os.path.join(self.dir.name, "verarbeitungsverzeichnis.json")
        patch = mock.patch.object(pr, "FILE", self.file)
        patch.start()
        self.addCleanup(patch.stop)

    def post(self, values, revision=0, user=ADMIN):
        with mock.patch.object(privacy_info, "audit") as self.audit:
            return privacy_info.save_processing_record(ProcessingRecordModel(revision=revision, values=values), user)

    def status(self, *args, **kwargs):
        with self.assertRaises(Exception) as ctx:
            self.post(*args, **kwargs)
        return ctx.exception.status_code

    def test_save_and_read_again(self):
        out = self.post({"controller": "  Firma GmbH\r\nMusterweg 1 ", "dpo": "Dora Schutz"})
        self.assertEqual(out["revision"], 1)
        got = privacy_info.get_processing_record(ADMIN)
        self.assertEqual(got["values"]["controller"], "Firma GmbH\nMusterweg 1")
        self.assertEqual(got["values"]["remarks"], "")
        self.assertEqual((got["revision"], got["savedAt"]), (1, out["savedAt"]))
        self.assertEqual({f["key"] for f in got["fields"]}, set(got["values"]))
        self.assertEqual(self.audit.call_args.args[1], "processing-record-save")
        self.assertNotIn("Schutz", str(self.audit.call_args))
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)

    def test_someone_else_saved(self):
        self.post({"contact": "Anna"})
        self.assertEqual(self.status({"contact": "Bert"}, revision=0), 409)
        self.assertEqual(pr.load()["values"]["contact"], "Anna")
        self.assertEqual(self.post({"contact": "Bert"}, revision=1)["revision"], 2)

    def test_invalid_input(self):
        self.assertEqual(self.status({"contact": "x" * (pr.SHORT + 1)}), 400)
        self.assertEqual(self.status({"controller": "x" * (pr.LONG + 1)}), 400)
        self.assertEqual(self.status({"unbekannt": "x"}), 400)
        self.assertFalse(os.path.exists(self.file))

    def test_administrators_only(self):
        self.assertEqual(self.status({"contact": "x"}, user=OPERATOR), 403)
        with self.assertRaises(Exception) as ctx:
            privacy_info.get_processing_record(OPERATOR)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_disk_full(self):
        with mock.patch.object(pr, "save_json", side_effect=OSError("disk full")):
            self.assertEqual(self.status({"contact": "x"}), 500)

    def test_damaged_content_does_not_break_the_page(self):
        with open(self.file, "w", encoding="utf-8") as f:
            f.write('{"values": [1], "revision": "x"}')
        self.assertEqual(pr.load()["revision"], 0)
        self.assertEqual(set(pr.load()["values"].values()), {""})


if __name__ == "__main__":
    unittest.main()
