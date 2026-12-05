"""Logic fixes 2026-12 that need no dummy AD: locked accounts, report counts, deletion mail, leftovers."""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from test_dashboard import ADMIN, NOW, FakeDirectory, run, user_row  # noqa: E402

from samonboarding import config, reports  # noqa: E402
from samonboarding.ldap_client import LOCKOUT_COMPUTED, Row, row_is_locked  # noqa: E402
from samonboarding.routers import dashboard, deletion, templates  # noqa: E402


class LockedTests(unittest.TestCase):
    """lockoutTime stays > 0 after the lockout duration has passed (until the next logon)."""

    def test_computed_flag_decides(self):
        stale = Row("CN=a", {"lockoutTime": "133000000000000000", LOCKOUT_COMPUTED: "0"})
        locked = Row("CN=b", {"lockoutTime": "133000000000000000", LOCKOUT_COMPUTED: "16"})
        other_bits = Row("CN=c", {"lockoutTime": "0", LOCKOUT_COMPUTED: str(0x800000)})  # password expired only
        self.assertFalse(row_is_locked(stale))
        self.assertTrue(row_is_locked(locked))
        self.assertFalse(row_is_locked(other_bits))

    def test_fallback_without_the_attribute(self):
        self.assertTrue(row_is_locked(Row("CN=a", {"lockoutTime": "133000000000000000"})))
        self.assertFalse(row_is_locked(Row("CN=a", {"lockoutTime": "0"})))
        self.assertTrue(row_is_locked(Row("CN=a", {"lockoutTime": "1", LOCKOUT_COMPUTED: "kaputt"})))

    def test_start_page_counts_only_real_lockouts(self):
        directory = FakeDirectory(
            locked=[
                user_row("carl", lockoutTime="133000000000000000", **{LOCKOUT_COMPUTED: "16"}),
                user_row("erna", lockoutTime="133000000000000000", **{LOCKOUT_COMPUTED: "0"}),  # expired
            ]
        )
        out = run(ADMIN, directory)
        self.assertEqual(out["locked"], {"count": 1})
        attrs = [a for _b, flt, a in directory.searches if "lockoutTime" in flt]
        self.assertIn(LOCKOUT_COMPUTED, attrs[0])


class InactiveRuleTests(unittest.TestCase):
    """The offboarding list marks exactly what the start page card counts (inactive_filter)."""

    def row(self, uac="512", created_days=400, logon_days=None):
        attrs = {"userAccountControl": uac}
        if created_days is not None:
            attrs["whenCreated"] = dashboard.generalized_time(NOW - created_days * 86400)
        if logon_days is not None:
            attrs["lastLogonTimestamp"] = str(dashboard.filetime(NOW - logon_days * 86400))
        return Row("CN=x", attrs)

    def test_rule(self):
        inactive = dashboard.counts_as_inactive
        self.assertTrue(inactive(self.row(logon_days=120), NOW))
        self.assertTrue(inactive(self.row(), NOW))  # never logged on
        self.assertFalse(inactive(self.row(logon_days=10), NOW))
        self.assertFalse(inactive(self.row(uac="514"), NOW))  # disabled
        self.assertFalse(inactive(self.row(created_days=30), NOW))  # new account
        self.assertFalse(inactive(self.row(created_days=None), NOW))  # unknown: not counted (the filter neither)


class ReportCountTests(unittest.TestCase):
    def test_oldest_entry_by_utc_not_by_local_text(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(config, "REPORTS_DB_FILE", f"{tmp}/r.db"):
            older = datetime(2026, 3, 29, 0, 30, tzinfo=timezone(timedelta(hours=1)))  # 2026-03-28 23:30 UTC
            newer = datetime(2026, 3, 29, 0, 15, tzinfo=timezone.utc)
            reports.write_audit("a", "x", ts=newer)
            reports.write_audit("a", "y", ts=older)
            # the local time texts (as written under different offsets) sort the other way round than the times
            with reports._db() as conn:
                conn.execute("UPDATE audit SET ts = '2026-03-29T00:30:00+01:00' WHERE action = 'y'")
                conn.execute("UPDATE audit SET ts = '2026-03-29T00:15:00+00:00' WHERE action = 'x'")
            self.assertEqual(reports.counts()["audit"]["oldest"], "2026-03-29T00:30:00+01:00")
            self.assertEqual(reports.counts()["applog"], {"count": 0, "oldest": None})


class DeletionMailTests(unittest.TestCase):
    def outcome(self, results):
        captured = {}

        def render(user, title, accent, intro, rows):
            captured["rows"] = rows
            return "text", "html"

        bg = mock.Mock()
        with (
            mock.patch.object(deletion, "_notify_enabled", lambda user: True),
            mock.patch.object(deletion, "render_mail", render),
        ):
            deletion._queue_mail(bg, {"username": "admin", "email": "a@x"}, "Anna", "anna", results, True)
        return dict((r[0], r[1]) for r in captured["rows"])["Ergebnis:"]

    def row(self, status):
        return {"status": status, "label": "Basisordner", "path": "\\\\fs\\home$\\anna", "files": 0, "takeovers": 0}

    def test_folders_already_missing_are_not_reported_as_deleted(self):
        self.assertEqual(
            self.outcome([self.row("missing")]), "Das AD-Konto wurde gelöscht (die Ordner waren nicht mehr vorhanden)."
        )
        self.assertEqual(self.outcome([self.row("deleted"), self.row("missing")]), "Konto und Ordner wurden gelöscht.")
        self.assertEqual(self.outcome([]), "Das AD-Konto wurde gelöscht (keine Ordner).")


class LeftoverTests(unittest.TestCase):
    def test_unused_template_mail_is_not_saved_description_and_pager_are(self):
        clean = templates.sanitize_template(
            {"name": "T", "mail": "info@firma.local", "description": "Vertrieb", "pager": "4711"}
        )
        self.assertNotIn("mail", clean)
        self.assertEqual((clean["description"], clean["pager"]), ("Vertrieb", "4711"))

    def test_template_dialog_has_description_and_pager(self):
        html = _paths.web_source()
        self.assertIn('id="tpl-description"', html)
        self.assertIn('id="tpl-pager"', html)
        self.assertNotIn('id="tpl-mail"', html)

    def test_ad_backend_setting_is_gone(self):
        self.assertNotIn("backend", config.default_config)
        with open(os.path.join(_paths.ROOT, "samonboarding", "config.py"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertNotIn("AD_BACKEND", source)

    def test_start_page_comment_is_current(self):
        self.assertNotIn("60-second cache", _paths.web_source())


if __name__ == "__main__":
    unittest.main()
