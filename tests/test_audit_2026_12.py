"""Code audit 2026-12: regression tests for the confirmed findings (each one fails on the state before the audit)."""

import os
import sys
import unittest
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

import contextlib  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from fastapi import HTTPException  # noqa: E402

from samonboarding import config, ldap_client, permissions, sessions  # noqa: E402


class StaleAdminRoleTests(unittest.TestCase):
    """Routes that only use is_admin() (templates with static passwords, restore, operator limits) must re-check the
    role in AD like require_admin does - not trust a login from hours ago."""

    def _session(self, age):
        token = sessions.create_session({"username": "admin", "bind_user": "admin@firma.local", "password": "x"})
        user = sessions.active_sessions[token]
        user["role"] = "Administrator"
        user["created"] = time.time() - age
        self.addCleanup(sessions.drop_session, token)
        return token, user

    def _patched(self, role):
        @contextlib.contextmanager
        def ad_session(u):
            yield object()

        return contextlib.ExitStack(), [
            mock.patch.object(ldap_client, "ad_session", ad_session),
            mock.patch.object(permissions, "check_user_role", return_value=(role, "", "", "")),
        ]

    def test_demoted_admin_gets_no_static_template_password(self):
        from samonboarding.routers import templates

        token, user = self._session(age=permissions.ROLE_RECHECK_SECONDS + 5)
        stack, patches = self._patched("Account Operator")
        with stack:
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(
                mock.patch.object(templates, "load_json", return_value=[{"name": "T", "staticPwd": "Beispiel-1"}])
            )
            with self.assertRaises(HTTPException) as ctx:
                templates.get_templates(user)
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertNotIn(token, sessions.active_sessions)

    def test_is_admin_still_true_for_a_real_admin(self):
        _, user = self._session(age=permissions.ROLE_RECHECK_SECONDS + 5)
        stack, patches = self._patched("Administrator")
        with stack:
            for p in patches:
                stack.enter_context(p)
            self.assertTrue(permissions.is_admin(user))
        self.assertFalse(permissions.is_admin({"role": "Account Operator"}))


class LoginSizeTests(unittest.TestCase):
    """Huge user names must not reach the DC, the report database or the throttle table."""

    def test_too_long_name_is_refused_before_anything_else(self):
        from samonboarding.models import LoginModel
        from samonboarding.routers import auth

        request = mock.Mock()
        request.client.host = "10.0.10.5"
        with (
            mock.patch.object(auth, "load_json", return_value={"domain": "firma.local", "dc_ip": "dc01.firma.local"}),
            mock.patch.object(auth, "ldap_connection") as connect,
            mock.patch.object(auth, "audit") as audit,
            mock.patch.object(auth, "throttle_check") as throttle,
        ):
            for name, password in (("a" * 100_000, "x"), ("admin", "p" * 100_000)):
                with self.assertRaises(HTTPException) as ctx:
                    auth.login(LoginModel(username=name, password=password), request, mock.Mock())
                self.assertEqual(ctx.exception.status_code, 401)
        connect.assert_not_called()
        audit.assert_not_called()
        throttle.assert_not_called()

    def test_report_fields_are_capped(self):
        from samonboarding import reports

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "reports.db")
            with mock.patch.object(config, "REPORTS_DB_FILE", db):
                reports.write_audit("x" * 100_000, "login", "y" * 100_000, ok=False)
                with sqlite3.connect(db) as conn:
                    actor, target = conn.execute("SELECT actor, target FROM audit").fetchone()
        self.assertEqual(len(actor), reports.MAX_FIELD)
        self.assertEqual(len(target), reports.MAX_FIELD)


class SameOriginTests(unittest.TestCase):
    """The program only speaks HTTPS: a page on http://<same host> must not send write requests."""

    def _req(self, origin):
        request = mock.Mock()
        request.headers = {"origin": origin, "host": "srv.firma.local:9500"}
        return request

    def test_http_origin_refused_in_production(self):
        from samonboarding import main

        with mock.patch.dict(os.environ, {"ALLOW_HTTP": ""}):
            self.assertTrue(main._same_origin(self._req("https://srv.firma.local:9500")))
            self.assertFalse(main._same_origin(self._req("http://srv.firma.local:9500")))
        with mock.patch.dict(os.environ, {"ALLOW_HTTP": "1"}):  # development only
            self.assertTrue(main._same_origin(self._req("http://srv.firma.local:9500")))


class DiagnoseLearnsNewestNamesTests(unittest.TestCase):
    """With more than 5000 log entries the diagnostic package must still know the NEWEST names (its log lines are
    the newest ones) - before, an unordered LIMIT learned only the oldest."""

    def test_newest_name_is_replaced(self):
        from samonboarding import anonymize, diagnose

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "reports.db")
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ts_utc TEXT, actor TEXT, "
                    "action TEXT, target TEXT, ok INTEGER, details TEXT)"
                )
                conn.executemany(
                    "INSERT INTO audit (ts, ts_utc, actor, action, target, ok, details) VALUES ('', '', ?, ?, ?, 1, ?)",
                    [("admin", "pwdreset", f"user{i:05d}", "{}") for i in range(5100)],
                )
                conn.execute(
                    "INSERT INTO audit (ts, ts_utc, actor, action, target, ok, details) "
                    "VALUES ('', '', 'admin', 'deletion-execute', 'kbauer', 0, '{\"sam\": \"zkoch\"}')"
                )
            anon = anonymize.Anonymizer()
            with mock.patch.object(config, "REPORTS_DB_FILE", db), mock.patch.object(config, "DATA_DIR", Path(tmp)):
                with mock.patch.object(ldap_client, "directory_info", return_value={}):
                    diagnose.learn_known_values(anon)
            text = anon.text("Loeschauftrag: Fehler bei kbauer, zkoch")
        self.assertNotIn("kbauer", text)
        self.assertNotIn("zkoch", text)


class BackupLeftoverTests(unittest.TestCase):
    """A failed version-change backup must not leave a full copy of data/ (with the SMTP password) behind."""

    def test_failed_backup_leaves_no_partial_copy(self):
        import tarfile

        from samonboarding import datastate

        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "smtp_config.json").write_text('{"password": "x"}', encoding="utf-8")
            (data / "backups").mkdir()
            (data / "backups" / "vor-2.0.0-20260101-000000.tar.gz.tmp").write_text("old leftover", encoding="utf-8")
            with mock.patch.object(tarfile.TarFile, "add", side_effect=OSError("No space left on device")):
                with self.assertRaises(OSError):
                    datastate.backup(data, "2.11.1")
            self.assertEqual(sorted(p.name for p in (data / "backups").iterdir()), [])


class MailSignatureTests(unittest.TestCase):
    """The mail signature names the installed release including the security update (as the changelog of 2.11.1
    promises for the test mail), not only the program version."""

    def test_signature_with_security_update(self):
        from samonboarding import mailer, updatecheck

        with mock.patch.object(updatecheck, "installed", return_value="2.11.1-s3"):
            text, html = mailer.render_mail("admin", "Test", "#000000", "Intro", [])
        self.assertIn("SAMONBOARDING Suite v2.11.1-s3", text)
        self.assertIn("SAMONBOARDING Suite v2.11.1-s3", html)


class InterfaceTests(unittest.TestCase):
    """Failed saves and tests were shown as green, self-hiding success messages; some texts stayed German."""

    def setUp(self):
        self.app = (Path(_paths.ROOT) / "samonboarding" / "web" / "app.js").read_text(encoding="utf-8")

    def test_server_errors_are_shown_as_errors(self):
        import re

        unmarked = re.findall(r"alert\((?:err|result|data)\.detail \|\| (?:\"[^\"]*\"|'[^']*')\);", self.app)
        self.assertEqual(unmarked, [])
        self.assertIn('res.json().catch(() => ({}));\n        alert(detailText(err.detail) || "Login', self.app)

    def test_missing_english_texts(self):
        from samonboarding import i18n

        self.assertEqual(i18n.tr("+3 weitere", "en"), "+3 more")
        self.assertEqual(i18n.tr("Login fehlgeschlagen.", "en"), "Sign-in failed.")
        self.assertNotIn("users.length + ' Konten'", self.app)  # "1 Konten" on the delete page


class TemplatePasswordTests(unittest.TestCase):
    """No unused static password stored for random-password templates; "static" needs a password."""

    def test_static_password_only_where_used(self):
        from samonboarding.routers import templates

        base = {"name": "T", "naming": "%FIRSTNAME%.%LASTNAME%"}
        saved = templates.sanitize_template(dict(base, pwdMode="random", staticPwd="Beispiel-1"))
        self.assertEqual(saved["staticPwd"], "")
        saved = templates.sanitize_template(dict(base, pwdMode="static", staticPwd="Beispiel-1"))
        self.assertEqual(saved["staticPwd"], "Beispiel-1")
        with self.assertRaises(HTTPException) as ctx:
            templates.sanitize_template(dict(base, pwdMode="static", staticPwd=""))
        self.assertEqual(ctx.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
