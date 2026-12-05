"""Code audit 2026-12 (suggestions): Kerberos errors of one account affect only that account, Kerberos on 389 comes
before LDAPS without certificate check, and administrators see a notice while LDAPS is not verified."""

import contextlib
import os
import sys
import unittest
from unittest import mock

import _paths

try:
    import fastapi  # noqa: F401
except ImportError:  # without installed packages: use the scenario stub modules
    sys.path.insert(0, os.path.join(_paths.TESTS, "scenarios", "stubs"))

from ldap3.core.exceptions import LDAPBindError  # noqa: E402

from samonboarding import kerberos, ldap_client, ldap_seal  # noqa: E402

ETYPE_NOSUPP = Exception("KDC has no support for encryption type -1765328370")
PRINCIPAL_UNKNOWN = Exception("Client not found in Kerberos database -1765328378")
NO_KDC = Exception("Cannot contact any KDC for realm")


class AccountErrorTests(unittest.TestCase):
    def setUp(self):
        ldap_seal._kerberos_seen.clear()
        ldap_seal._kerberos_missing.clear()
        ldap_seal._kerberos_principals_seen.clear()

    def _start(self, principal, error=None, kerberos_only=False):
        used = []

        def context(user, password, hostname, protocol):
            used.append(protocol)
            return mock.Mock(step=mock.Mock(return_value=b"token"))

        def ticket(principal_name, password):
            if error:
                raise error
            return kerberos.Ticket(None, None, "MEMORY:test")

        conn = mock.Mock(response=[])
        conn.search.return_value = False
        krb = {"principal": principal, "target": "dc01.firma.local"}
        with (
            mock.patch.object(ldap_seal, "_client_context", side_effect=context),
            mock.patch.object(kerberos, "new_ticket", side_effect=ticket),
            mock.patch.object(kerberos, "destroy_ticket"),
        ):
            kind = ldap_seal._start(conn, principal, "x", "dc01.firma.local", krb, kerberos_only)[2]
        return kind, used

    def test_error_of_one_account_does_not_switch_the_others_to_ntlm(self):
        kind, _ = self._start("alt@FIRMA.LOCAL", ETYPE_NOSUPP)
        self.assertEqual(kind, "ntlm")
        self.assertEqual(ldap_seal._kerberos_missing, {})  # the DC is not marked as without Kerberos
        self.assertEqual(self._start("anna@FIRMA.LOCAL")[0], "kerberos")

    def test_account_without_aes_key_still_signs_in_after_kerberos_worked_for_others(self):
        self._start("anna@FIRMA.LOCAL")  # Kerberos works for the DC
        kind, used = self._start("alt@FIRMA.LOCAL", ETYPE_NOSUPP)  # before: SealError = "DC nicht erreichbar"
        self.assertEqual((kind, used), ("ntlm", ["ntlm"]))

    def test_no_ntlm_for_an_account_that_had_kerberos(self):
        self._start("anna@FIRMA.LOCAL")
        with self.assertRaises(ldap_seal.KerberosNotPossible) as ctx:
            self._start("anna@FIRMA.LOCAL", ETYPE_NOSUPP)  # a forged KRB-ERROR must not force NTLM
        self.assertTrue(ctx.exception.final)

    def test_unknown_principal_is_not_a_wrong_password(self):
        self.assertEqual(kerberos.credential_error(PRINCIPAL_UNKNOWN), "")
        self.assertTrue(kerberos.account_error(PRINCIPAL_UNKNOWN))
        self.assertEqual(self._start("anna.meier@FIRMA.LOCAL", PRINCIPAL_UNKNOWN)[0], "ntlm")

    def test_wrong_password_still_never_tried_with_ntlm(self):
        with self.assertRaises(LDAPBindError):
            self._start("anna@FIRMA.LOCAL", Exception("Preauthentication failed -1765328360"))

    def test_network_error_after_kerberos_worked_is_final(self):
        self._start("anna@FIRMA.LOCAL")
        with self.assertRaises(ldap_seal.KerberosNotPossible) as ctx:
            self._start("bob@FIRMA.LOCAL", NO_KDC)
        self.assertTrue(ctx.exception.final)

    def test_kerberos_only_never_uses_ntlm(self):
        with self.assertRaises(ldap_seal.KerberosNotPossible) as ctx:
            self._start("anna@FIRMA.LOCAL", NO_KDC, kerberos_only=True)
        self.assertFalse(ctx.exception.final)

    def test_foreign_domain_prefix_gets_no_kerberos(self):
        self.assertEqual(kerberos.principal("OTHER\\bob", "firma.local"), "")
        self.assertEqual(kerberos.principal("FIRMA\\bob", "firma.local"), "bob@FIRMA.LOCAL")
        with (
            mock.patch.object(kerberos, "available", return_value=True),
            mock.patch.object(kerberos, "ensure_config"),
            mock.patch.object(ldap_client, "load_json", return_value={"domain": "firma.local"}),
        ):
            self.assertIsNone(ldap_client._kerberos_for("dc01.firma.local", "OTHER\\bob"))


class OrderTests(unittest.TestCase):
    """Without LDAP_CA_FILE: Kerberos on 389 (the DC proves who it is) before LDAPS without certificate check."""

    KRB = {"principal": "anna@FIRMA.LOCAL", "target": "dc01.firma.local"}

    def setUp(self):
        ldap_seal._kerberos_missing.clear()
        ldap_client._ldaps_seen.clear()
        ldap_client._ldaps_missing.clear()

    def _connect(self, results):
        calls = []

        def fake_open(dc, user, password, kind, krb=None):
            calls.append((kind, bool(krb)))
            outcome = results.get(kind)
            if isinstance(outcome, Exception):
                raise outcome
            conn = mock.Mock()
            conn.sob_transport = kind
            return conn

        with (
            mock.patch.object(ldap_client, "LDAP_CA_FILE", ""),
            mock.patch.object(ldap_client, "LDAP_SASL_ENCRYPTION", True),
            mock.patch.object(ldap_client, "LDAP_ALLOW_PLAIN", False),
            mock.patch.object(ldap_client, "_kerberos_for", return_value=self.KRB),
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "x"):
                pass
        return calls

    def test_kerberos_before_unverified_ldaps(self):
        self.assertEqual(self._connect({}), [("ldap-kerberos", True)])

    def test_without_kerberos_ldaps_as_before_and_no_second_kerberos_try(self):
        calls = self._connect(
            {"ldap-kerberos": ldap_seal.KerberosNotPossible("no KDC"), "ldaps": OSError("connection refused")}
        )
        self.assertEqual(calls, [("ldap-kerberos", True), ("ldaps", False), ("ldap-sealed", False)])

    def test_final_kerberos_refusal_tries_nothing_weaker(self):
        with self.assertRaises(ldap_client.DcUnreachable):
            self._connect({"ldap-kerberos": ldap_seal.KerberosNotPossible("blocked", final=True)})

    def test_with_ca_file_the_order_is_unchanged(self):
        calls = []

        def fake_open(dc, user, password, kind, krb=None):
            calls.append(kind)
            return mock.Mock(sob_transport=kind)

        with (
            mock.patch.object(ldap_client, "LDAP_CA_FILE", "/app/data/ca.pem"),
            mock.patch.object(ldap_client, "_kerberos_for", return_value=self.KRB),
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "x"):
                pass
        self.assertEqual(calls, ["ldaps"])


class UnverifiedLdapsNoticeTests(unittest.TestCase):
    def test_notice_only_for_ldaps_without_ca_file(self):
        from samonboarding.routers import auth

        admin = {"role": "Administrator"}
        cases = (("", "ldaps", True), ("/app/data/ca.pem", "ldaps", False), ("", "ldap-sealed-kerberos", False))
        for ca, kind, shown in cases:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(ldap_client, "LDAP_CA_FILE", ca))
                stack.enter_context(mock.patch.dict(ldap_client.last_transport, {"kind": kind, "dc": "dc01"}))
                stack.enter_context(mock.patch.object(auth, "is_admin", return_value=True))
                stack.enter_context(mock.patch.object(auth.datastate, "compose_notice", return_value=None))
                stack.enter_context(mock.patch.object(auth.updatecheck, "notice", return_value=None))
                kinds = [n["kind"] for n in auth.get_host_notices(admin)["notices"]]
            self.assertEqual("ldaps-unverified" in kinds, shown, (ca, kind))


if __name__ == "__main__":
    unittest.main()
