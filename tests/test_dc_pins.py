"""Trusted DC certificates (2.13.0): the LDAPS certificate of a DC is pinned on first contact and checked before every
bind afterwards - the same rules as in SAMAUDIT (trust on first use with pinning)."""

import contextlib
import datetime as dt
import io
import os
import tempfile
import unittest
from unittest import mock

import _paths  # noqa: F401
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from samonboarding import config, dc_pins, ldap_client

NOW = dt.datetime.now(dt.timezone.utc)
SA, CLIENT = ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="FIRMA-CA"):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def leaf(name, ca=None, eku=SA, days=30):
    """Server certificate for name, issued by ca (key, cert) - or self-signed (Samba) without ca."""
    key = ec.generate_private_key(ec.SECP256R1())
    issuer_key, issuer_name = (ca[0], ca[1].subject) if ca else (key, _name(name))
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


class PinStore(unittest.TestCase):
    """Every test with its own data/dc-zertifikate.json; audit entries collected instead of written."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = os.path.join(self.tmp.name, "dc-zertifikate.json")
        self.audits = []
        for patch in (
            mock.patch.object(config, "DC_PINS_FILE", self.file),
            mock.patch.object(config, "PIN_NEW_DC", "approve"),
            mock.patch.object(dc_pins, "_audit", side_effect=lambda action, host, **kw: self.audits.append(action)),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def rejected(self, host, chain):
        try:
            dc_pins.check(host, chain)
            return False
        except dc_pins.PinMismatch:
            return True


class CheckTests(PinStore):
    def test_first_contact_pins_the_ca_and_a_renewal_keeps_working(self):
        ca = make_ca()
        self.assertTrue(dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local", ca), der(ca[1])])["firstUse"])
        pin = dc_pins.get_pin("dc01.firma.local")
        self.assertTrue(pin["isCa"])  # the CA, not the DC's own certificate
        self.assertEqual(pin["fingerprint"], dc_pins.fingerprint(ca[1]))
        renewed = leaf("dc01.firma.local", ca, days=700)
        self.assertFalse(dc_pins.check("dc01.firma.local", [renewed, der(ca[1])])["firstUse"])
        # the DC sends only its own certificate this time: the signature still leads to the pinned CA
        self.assertFalse(dc_pins.check("dc01.firma.local", [renewed])["firstUse"])
        self.assertEqual(self.audits, ["dc-cert-pinned"])
        self.assertEqual(oct(os.stat(self.file).st_mode & 0o777), "0o600")

    def test_man_in_the_middle_is_refused(self):
        ca, other = make_ca(), make_ca("ANGREIFER-CA")
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local", ca), der(ca[1])])
        self.assertTrue(self.rejected("dc01.firma.local", [leaf("dc01.firma.local", other), der(other[1])]))
        self.assertTrue(self.rejected("dc01.firma.local", [leaf("dc01.firma.local")]))  # self-signed by someone
        # same CA, but another name (any server certificate of the enterprise CA)
        self.assertTrue(self.rejected("dc01.firma.local", [leaf("eve.firma.local", ca), der(ca[1])]))
        # same CA and name, but a client certificate
        self.assertTrue(self.rejected("dc01.firma.local", [leaf("dc01.firma.local", ca, eku=CLIENT), der(ca[1])]))
        self.assertTrue(self.rejected("dc01.firma.local", []))
        self.assertIn("dc-cert-mismatch", self.audits)
        self.assertEqual(dc_pins.get_pin("dc01.firma.local")["fingerprint"], dc_pins.fingerprint(ca[1]))

    def test_samba_self_signed_is_pinned_itself(self):
        cert = leaf("dc1.samba.lan")
        result = dc_pins.check("dc1.samba.lan", [cert])
        self.assertTrue(result["firstUse"])
        self.assertFalse(dc_pins.get_pin("dc1.samba.lan")["isCa"])
        self.assertFalse(dc_pins.check("dc1.samba.lan", [cert])["firstUse"])
        self.assertTrue(self.rejected("dc1.samba.lan", [leaf("dc1.samba.lan")]))  # a new self-signed one

    def test_further_address_of_the_name(self):
        ca = make_ca()
        dc_pins.check("firma.local [192.0.2.1]", [leaf("dc01.firma.local", ca), der(ca[1])])
        # no DC names known yet: a workstation certificate of the same CA must not pose as a DC
        self.assertTrue(self.rejected("firma.local [192.0.2.8]", [leaf("pc0815.firma.local", ca), der(ca[1])]))
        # a certificate for the configured name itself is adopted
        self.assertFalse(dc_pins.check("firma.local [192.0.2.7]", [leaf("firma.local", ca), der(ca[1])])["firstUse"])
        dc_pins.remember_dc_names(["DC01.firma.local", "dc02.firma.local"])  # read after a sign-in
        self.assertTrue(self.rejected("firma.local [192.0.2.9]", [leaf("eve.firma.local", ca), der(ca[1])]))
        self.assertFalse(
            dc_pins.check("firma.local [192.0.2.2]", [leaf("dc02.firma.local", ca), der(ca[1])])["firstUse"]
        )
        self.assertEqual(dc_pins.delete_pins("firma.local"), 3)  # reset by name removes all its addresses

    def test_further_samba_dc_waits_for_approval(self):
        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        second = leaf("dc2.samba.lan")
        with self.assertRaises(dc_pins.PinPending):
            dc_pins.check("samba.lan [192.0.2.2]", [second])
        waiting = dc_pins.pending()["samba.lan [192.0.2.2]"]
        self.assertIsNone(dc_pins.get_pin("samba.lan [192.0.2.2]"))
        self.assertFalse(dc_pins.approve("samba.lan [192.0.2.2]", "anna", "00" * 32))  # only the certificate shown
        self.assertTrue(dc_pins.approve("samba.lan [192.0.2.2]", "anna", waiting["fingerprint"]))
        self.assertFalse(dc_pins.check("samba.lan [192.0.2.2]", [second])["firstUse"])
        self.assertEqual(dc_pins.pending(), {})
        self.assertIn("dc-cert-approved", self.audits)

    def test_auto_trusts_a_further_samba_dc_of_the_domain(self):
        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        with mock.patch.object(config, "PIN_NEW_DC", "auto"):
            self.assertTrue(dc_pins.check("samba.lan [192.0.2.2]", [leaf("dc2.samba.lan")])["firstUse"])
            self.assertTrue(self.rejected("samba.lan [192.0.2.3]", [leaf("evil.example")]))

    def test_pending_list_is_bounded_and_discardable(self):
        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        for i in range(30):
            with self.assertRaises(dc_pins.PinPending):
                dc_pins.check(f"samba.lan [198.51.100.{i}]", [leaf("dc.samba.lan")])
        self.assertLessEqual(len(dc_pins.pending()), dc_pins.MAX_PENDING)
        host = next(iter(dc_pins.pending()))
        self.assertTrue(dc_pins.discard(host, "anna"))
        self.assertFalse(dc_pins.discard(host, "anna"))

    def test_an_old_waiting_entry_never_replaces_a_pin(self):
        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        with self.assertRaises(dc_pins.PinPending):
            dc_pins.check("samba.lan [192.0.2.2]", [leaf("dc2.samba.lan")])
        fp = dc_pins.pending()["samba.lan [192.0.2.2]"]["fingerprint"]
        with mock.patch.object(config, "PIN_NEW_DC", "auto"):
            dc_pins.check("samba.lan [192.0.2.2]", [leaf("dc2.samba.lan")])  # pinned another way meanwhile
        before = dc_pins.get_pin("samba.lan [192.0.2.2]")["fingerprint"]
        self.assertFalse(dc_pins.approve("samba.lan [192.0.2.2]", "anna", fp))
        self.assertEqual(dc_pins.get_pin("samba.lan [192.0.2.2]")["fingerprint"], before)

    def test_a_broken_file_is_never_read_as_nothing_pinned(self):
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])
        with open(self.file, "w", encoding="utf-8") as f:
            f.write("{kaputt")
        with self.assertRaises(dc_pins.PinStoreError):
            dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])  # no new "first contact"
        with self.assertRaises(dc_pins.PinStoreError):
            dc_pins.list_pins()
        with open(self.file, encoding="utf-8") as f:
            self.assertEqual(f.read(), "{kaputt")  # nothing overwritten
        with self.assertRaises(dc_pins.PinStoreError):
            dc_pins.delete_pins("dc01.firma.local")
        self.assertEqual(dc_pins.delete_pins(), 0)  # resetting all repairs it (the broken file is kept aside)
        self.assertEqual(dc_pins.list_pins(), [])
        self.assertTrue([n for n in os.listdir(self.tmp.name) if ".corrupt-" in n])

    def test_summary_has_no_names(self):
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])
        summary = dc_pins.summary()
        self.assertEqual((summary["pinned"], summary["pending"], summary["mode"]), (1, 0, "auto"))
        self.assertNotIn("firma", str(summary))

    def test_command_line(self):
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])
        out = io.StringIO()
        with mock.patch("samonboarding.diagnose._drop_root"), contextlib.redirect_stdout(out):
            self.assertEqual(dc_pins._cli(["list"]), 0)
            self.assertEqual(dc_pins._cli(["reset", "dc01.firma.local"]), 0)
            self.assertEqual(dc_pins._cli(["bogus"]), 2)
        self.assertIn("dc01.firma.local", out.getvalue())
        self.assertIn("1 pinned certificate(s) removed", out.getvalue())
        self.assertEqual(dc_pins.list_pins(), [])
        self.assertIn("dc-cert-reset", self.audits)


class FakeSocket:
    def __init__(self, chain, peer="192.0.2.10"):
        self.chain, self.peer = chain, peer

    def get_unverified_chain(self):
        return self.chain

    def getpeercert(self, binary_form=False):
        return self.chain[0] if self.chain else None

    def getpeername(self):
        return (self.peer, 636)


class FakeConnection:
    """ldap3.Connection stand-in: records whether the password (bind) was sent."""

    made = []

    def __init__(self, server, **kw):
        self.kw, self.bound, self.socket, self.last_error = kw, False, None, ""
        self.chain = FakeConnection.chain
        FakeConnection.made.append(self)

    def open(self):
        self.socket = FakeSocket(self.chain)

    def bind(self):
        self.bound = True
        return FakeConnection.bind_ok

    def unbind(self):
        pass


class LdapClientTests(PinStore):
    def setUp(self):
        super().setUp()
        ldap_client._ldaps_seen.clear()
        ldap_client._ldaps_missing.clear()
        FakeConnection.made, FakeConnection.bind_ok = [], True
        for patch in (
            mock.patch.object(ldap_client, "LDAP_CA_FILE", ""),
            mock.patch.object(ldap_client._config, "LDAP_CERT_MODE", "auto"),
            mock.patch.object(ldap_client.ldap3, "Server"),
            mock.patch.object(ldap_client.ldap3, "Connection", FakeConnection),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_check_before_the_bind_and_never_a_password_to_a_foreign_dc(self):
        ca = make_ca()
        FakeConnection.chain = [leaf("dc01.firma.local", ca), der(ca[1])]
        ldap_client._open("dc01.firma.local", "anna@firma.local", "geheim", "ldaps")
        self.assertTrue(FakeConnection.made[-1].bound)
        self.assertIs(FakeConnection.made[-1].kw["auto_bind"], False)
        self.assertIsNotNone(dc_pins.get_pin("dc01.firma.local"))
        other = make_ca("ANGREIFER-CA")
        FakeConnection.chain = [leaf("dc01.firma.local", other), der(other[1])]
        with self.assertRaises(ldap_client.CertificateChanged), self.assertLogs("samonboarding", "ERROR"):
            ldap_client._open("dc01.firma.local", "anna@firma.local", "geheim", "ldaps")
        self.assertFalse(FakeConnection.made[-1].bound)  # the password was not sent

    def test_wrong_password_is_a_bind_error_as_before(self):
        from ldap3.core.exceptions import LDAPBindError

        FakeConnection.chain, FakeConnection.bind_ok = [leaf("dc01.firma.local")], False
        with self.assertRaises(LDAPBindError) as e:
            ldap_client._open("dc01.firma.local", "anna@firma.local", "falsch", "ldaps")
        self.assertIn("automatic bind not successful", str(e.exception))

    def test_trust_mode_and_ca_file_do_not_pin(self):
        FakeConnection.chain = [leaf("dc01.firma.local")]
        with mock.patch.object(ldap_client._config, "LDAP_CERT_MODE", "trust"):
            self.assertFalse(ldap_client.pinning())
        with mock.patch.object(ldap_client, "LDAP_CA_FILE", "/app/data/ca.pem"):
            self.assertFalse(ldap_client.pinning())
        self.assertTrue(ldap_client.pinning())

    def _attempts(self, kerberos):
        from ldap3.core.exceptions import LDAPCommunicationError

        calls = []

        def fake_open(dc, user, password, kind, kerberos=None):
            calls.append(kind)
            raise LDAPCommunicationError("connection reset")  # someone blocks 636 (and 88)

        with (
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
            mock.patch.object(ldap_client, "_connection_attempts", return_value=["ldaps", "ldap-sealed", "ldap-plain"]),
            mock.patch.object(ldap_client, "_kerberos_or_none", return_value=kerberos),
            self.assertRaises(ldap_client.DcUnreachable),
            self.assertLogs("samonboarding", "WARNING"),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "geheim"):
                pass
        return calls

    def test_a_pinned_dc_never_gets_ntlm_or_clear_text(self):
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])
        self.assertEqual(self._attempts(None), ["ldaps"])
        # Kerberos stays allowed: the DC proves its identity there and the password is never sent
        self.assertEqual(self._attempts({"principal": "a", "target": "dc"}), ["ldap-kerberos", "ldaps"])

    def test_a_broken_pin_file_fails_closed(self):
        with open(self.file, "w", encoding="utf-8") as f:
            f.write("{kaputt")
        with self.assertLogs("samonboarding", "ERROR"):
            self.assertTrue(ldap_client.pinned("dc01.firma.local"))
        self.assertEqual(self._attempts(None), ["ldaps"])  # never 389 with a broken file
        FakeConnection.chain = [leaf("dc01.firma.local")]
        with self.assertRaises(ldap_client.CertificateChanged), self.assertLogs("samonboarding", "ERROR"):
            ldap_client._open("dc01.firma.local", "anna@firma.local", "geheim", "ldaps")
        self.assertFalse(FakeConnection.made[-1].bound)

    def test_pinned_during_this_sign_in_then_no_389(self):
        from ldap3.core.exceptions import LDAPCommunicationError

        calls = []

        def fake_open(dc, user, password, kind, kerberos=None):
            calls.append(kind)
            if kind == "ldaps":
                dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])  # pinned, then the bind breaks off
            raise LDAPCommunicationError("connection reset")

        with (
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
            mock.patch.object(ldap_client, "_connection_attempts", return_value=["ldaps", "ldap-sealed"]),
            mock.patch.object(ldap_client, "_kerberos_or_none", return_value=None),
            self.assertRaises(ldap_client.DcUnreachable),
            self.assertLogs("samonboarding", "WARNING"),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "geheim"):
                pass
        self.assertEqual(calls, ["ldaps"])

    def test_last_seen_write_failure_does_not_stop_a_sign_in(self):
        dc_pins.check("dc01.firma.local", [leaf("dc01.firma.local")])
        dc_pins._update_pin("dc01.firma.local", lastSeen="2000-01-01T00:00:00+00:00")
        cert = dc_pins.get_pin("dc01.firma.local")
        self.assertIsNotNone(cert)
        with mock.patch.object(dc_pins, "_save", side_effect=OSError("disk full")), self.assertLogs("samonboarding"):
            dc_pins.touch_pin("dc01.firma.local")  # only "last seen" is lost

    def test_certificate_change_never_falls_back_to_389(self):
        calls = []

        def fake_open(dc, user, password, kind, kerberos=None):
            calls.append(kind)
            raise ldap_client.CertificateChanged("anders")

        with (
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
            mock.patch.object(ldap_client, "_connection_attempts", return_value=["ldaps", "ldap-sealed"]),
            mock.patch.object(ldap_client, "_kerberos_or_none", return_value=None),
            self.assertRaises(ldap_client.CertificateChanged),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "geheim"):
                pass
        self.assertEqual(calls, ["ldaps"])

    def test_after_a_kerberos_sign_in_the_certificate_is_pinned_without_a_bind(self):
        FakeConnection.chain = [leaf("dc01.firma.local")]

        def fake_open(dc, user, password, kind, kerberos=None):
            return mock.Mock(sob_transport="ldap-sealed-kerberos" if kind == "ldap-kerberos" else kind)

        with (
            mock.patch.object(ldap_client, "_open", side_effect=fake_open),
            mock.patch.object(ldap_client, "_connection_attempts", return_value=["ldaps", "ldap-sealed"]),
            mock.patch.object(ldap_client, "_kerberos_or_none", return_value={"principal": "a", "target": "dc"}),
        ):
            with ldap_client.ldap_connection("dc01.firma.local", "anna@firma.local", "geheim"):
                pass
        self.assertIsNotNone(dc_pins.get_pin("dc01.firma.local"))
        self.assertFalse(FakeConnection.made[-1].bound)  # TLS handshake only, no password on 636
        self.assertTrue(ldap_client.pinned("dc01.firma.local"))

    def test_pin_key_with_several_addresses(self):
        sock = FakeSocket([], peer="192.0.2.2")
        with mock.patch(
            "socket.getaddrinfo", return_value=[(0, 0, 0, "", ("192.0.2.1", 636)), (0, 0, 0, "", ("192.0.2.2", 636))]
        ):
            self.assertEqual(ldap_client._pin_key("Firma.local", sock), "firma.local [192.0.2.2]")
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("192.0.2.1", 636))]):
            self.assertEqual(ldap_client._pin_key("dc01.firma.local", sock), "dc01.firma.local")
        self.assertEqual(ldap_client._pin_key("192.0.2.5", sock), "192.0.2.5")


class ApiTests(PinStore):
    def test_only_administrators_and_only_the_shown_certificate(self):
        from fastapi import HTTPException

        from samonboarding.models import DcPinDecisionModel
        from samonboarding.routers import dc_pins as api

        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        with self.assertRaises(dc_pins.PinPending):
            dc_pins.check("samba.lan [192.0.2.2]", [leaf("dc2.samba.lan")])
        admin, operator = (
            {"username": "anna", "role": "Administrator"},
            {"username": "otto", "role": "Account Operator"},
        )
        with self.assertRaises(HTTPException) as e:
            api.list_dc_pins(operator)
        self.assertEqual(e.exception.status_code, 403)
        listing = api.list_dc_pins(admin)
        self.assertEqual([p["host"] for p in listing["pins"]], ["samba.lan [192.0.2.1]"])
        self.assertNotIn("der", listing["pending"][0])
        fp = listing["pending"][0]["fingerprint"]
        for empty in ("", "abc"):  # never "whatever waits at this moment"
            with self.assertRaises(HTTPException) as e:
                api.decide_dc_pin(DcPinDecisionModel(host="samba.lan [192.0.2.2]", fingerprint=empty), admin)
            self.assertEqual(e.exception.status_code, 400)
        self.assertFalse(dc_pins.approve("samba.lan [192.0.2.2]", "anna", ""))
        with self.assertRaises(HTTPException) as e:
            api.decide_dc_pin(DcPinDecisionModel(host="samba.lan [192.0.2.2]", fingerprint="00" * 32), admin)
        self.assertEqual(e.exception.status_code, 409)
        with self.assertRaises(HTTPException):
            api.decide_dc_pin(DcPinDecisionModel(host="samba.lan [192.0.2.2]", fingerprint=fp), operator)
        api.decide_dc_pin(DcPinDecisionModel(host="samba.lan [192.0.2.2]", fingerprint=fp), admin)
        self.assertIsNotNone(dc_pins.get_pin("samba.lan [192.0.2.2]"))
        # resetting is not possible in the web interface - only on the server
        self.assertFalse([r for r in api.router.routes if "reset" in getattr(r, "path", "")])

    def test_waiting_dc_is_a_notice_for_administrators(self):
        from samonboarding.routers import auth

        dc_pins.check("samba.lan [192.0.2.1]", [leaf("samba.lan")])
        with self.assertRaises(dc_pins.PinPending):
            dc_pins.check("samba.lan [192.0.2.2]", [leaf("dc2.samba.lan")])
        with (
            mock.patch.object(auth, "is_admin", return_value=True),
            mock.patch.object(auth.datastate, "compose_notice", return_value=None),
            mock.patch.object(auth.updatecheck, "notice", return_value=None),
        ):
            kinds = [n["kind"] for n in auth.get_host_notices({"role": "Administrator"})["notices"]]
        self.assertIn("dc-pending", kinds)


if __name__ == "__main__":
    unittest.main()
