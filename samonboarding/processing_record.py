# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Record of processing activities (Art. 30 GDPR) for this application, ready to hand to the data protection officer.

The program fills in what it knows itself - always from the settings in force right now, never from a stored copy:
purposes, data, recipients, retention periods, security measures. The administrator adds what only the company knows
(controller, data protection officer, who has access ...). Only these additions are stored, in
data/verarbeitungsverzeichnis.json. The document itself is put together in the browser (web/app.js) for printing.

Every text exists in German and English ({"de": ..., "en": ...}): the document is written in the language of the UI.
"""

import logging
import threading
from datetime import datetime, timezone

from . import config, updatecheck
from .storage import load_json, save_json

log = logging.getLogger(__name__)
FILE = str(config.DATA_DIR / "verarbeitungsverzeichnis.json")
SHORT, LONG = 300, 4000
_lock = threading.Lock()


class Conflict(Exception):
    """Someone else saved in the meantime."""


def _t(de, en):
    return {"de": de, "en": en}


def _field(key, label, hint, required=False, long=False, suggestion=None):
    return {
        "key": key,
        "label": label,
        "hint": hint,
        "required": required,
        "long": long,
        "max": LONG if long else SHORT,
        # used in the document as long as the field is empty
        "suggestion": suggestion,
    }


FIELDS = [
    _field(
        "controller",
        _t("Verantwortlicher", "Controller"),
        _t(
            "Name und Anschrift des Unternehmens, Telefon oder E-Mail",
            "Name and address of the company, phone or email",
        ),
        required=True,
        long=True,
    ),
    _field(
        "dpo",
        _t("Datenschutzbeauftragter", "Data protection officer"),
        _t(
            "Name und Kontaktdaten. Ist keiner bestellt, das hier eintragen.",
            "Name and contact details. If none is appointed, say so here.",
        ),
        required=True,
        long=True,
    ),
    _field(
        "representative",
        _t("Vertreten durch", "Represented by"),
        _t("z. B. Geschäftsführung", "e.g. managing director"),
    ),
    _field(
        "contact",
        _t("Ansprechpartner in der IT", "Contact in IT"),
        _t("Wer betreut das Programm?", "Who looks after the program?"),
        required=True,
    ),
    _field(
        "legalBasis",
        _t("Rechtsgrundlage", "Legal basis"),
        _t(
            "Leer lassen, um den Vorschlag zu übernehmen. Bitte vom Datenschutzbeauftragten prüfen lassen.",
            "Leave empty to use the suggestion. Please have the data protection officer check it.",
        ),
        long=True,
        suggestion=_t(
            "Kontoverwaltung: Art. 6 Abs. 1 lit. b DSGVO (Durchführung des Beschäftigungsverhältnisses), ggf. in "
            "Verbindung mit § 26 BDSG. Berichte und Protokoll: Art. 6 Abs. 1 lit. f DSGVO (berechtigtes Interesse an "
            "Nachvollziehbarkeit und Sicherheit), Art. 32 DSGVO.",
            "Account administration: Art. 6(1)(b) GDPR (performance of the employment relationship) and, where "
            "applicable, national employment data protection law. Reports and log: Art. 6(1)(f) GDPR (legitimate "
            "interest in traceability and security), Art. 32 GDPR.",
        ),
    ),
    _field(
        "access",
        _t("Personen mit Zugriff", "People with access"),
        _t(
            "Welche Personen oder Abteilungen sind Administratoren oder Kontenoperatoren?",
            "Which people or departments are administrators or account operators?",
        ),
        required=True,
        long=True,
    ),
    _field(
        "processors",
        _t("Auftragsverarbeiter und externe Empfänger", "Processors and external recipients"),
        _t(
            "z. B. externer Mail-Anbieter oder IT-Dienstleister, mit Vertrag nach Art. 28. Gibt es keine: „keine“.",
            "e.g. external mail provider or IT service provider, with a contract under Art. 28. If none: “none”.",
        ),
        required=True,
        long=True,
    ),
    _field(
        "backups",
        _t("Eigene Datensicherungen", "Your own backups"),
        _t(
            "Wird der Datenordner gesichert? Wohin, und wie lange werden die Sicherungen aufbewahrt?",
            "Is the data folder backed up? Where to, and how long are the backups kept?",
        ),
        required=True,
        long=True,
    ),
    _field(
        "measures",
        _t("Weitere eigene Maßnahmen", "Further measures of your own"),
        _t(
            "z. B. Zutritt zum Serverraum, Schulungen, Berechtigungskonzept",
            "e.g. access to the server room, training, authorisation concept",
        ),
        long=True,
    ),
    _field(
        "dpia",
        _t("Datenschutz-Folgenabschätzung", "Data protection impact assessment"),
        _t(
            "Ergebnis der Prüfung, ob eine nötig ist (Art. 35 DSGVO)",
            "Result of the check whether one is needed (Art. 35 GDPR)",
        ),
        long=True,
    ),
    _field(
        "worksCouncil",
        _t("Betriebsrat", "Works council"),
        _t(
            "Beteiligt? Die Berichte zeichnen auf, was Administratoren tun (§ 87 Abs. 1 Nr. 6 BetrVG).",
            "Involved? The reports record what administrators do (in Germany: § 87(1) no. 6 BetrVG).",
        ),
        long=True,
    ),
    _field(
        "startDate",
        _t("Im Einsatz seit", "In use since"),
        _t("z. B. 01.11.2026", "e.g. 1 November 2026"),
    ),
    _field(
        "review",
        _t("Nächste Prüfung", "Next review"),
        _t("z. B. in einem Jahr", "e.g. in one year"),
    ),
    _field(
        "remarks",
        _t("Bemerkungen", "Remarks"),
        _t("Alles, was sonst wichtig ist", "Anything else that matters"),
        long=True,
    ),
]
KEYS = {f["key"]: f for f in FIELDS}


# --- the administrator's additions ------------------------------------------------------------------------------


def load():
    """{"revision", "savedAt", "values"} - unknown keys (from a newer version) are left out."""
    raw = _dict(FILE)
    stored = raw.get("values")
    stored = stored if isinstance(stored, dict) else {}
    revision = raw.get("revision")
    return {
        "revision": revision if isinstance(revision, int) else 0,
        "savedAt": str(raw.get("savedAt") or ""),
        "values": {k: str(stored.get(k) or "") for k in KEYS},
    }


def save(values, revision):
    """Saves the additions; revision = the one the form was loaded with. Raises ValueError / Conflict."""
    unknown = set(values) - set(KEYS)
    if unknown:
        raise ValueError("Unbekanntes Feld im Verarbeitungsverzeichnis.")
    clean = {}
    for key, field in KEYS.items():
        text = str(values.get(key) or "").replace("\r\n", "\n").strip()
        if len(text) > field["max"]:
            raise ValueError(f"Das Feld „{field['label']['de']}“ ist zu lang (höchstens {field['max']} Zeichen).")
        clean[key] = text
    with _lock:
        current = load()
        if current["revision"] != revision:
            raise Conflict
        data = {
            "revision": revision + 1,
            "savedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "values": clean,
        }
        save_json(FILE, data, invalidate=False)
    return data


# --- what the program knows itself ------------------------------------------------------------------------------


def _days(days):
    if days <= 0:
        return _t("unbegrenzt", "unlimited")
    return _t(f"{days} Tag" if days == 1 else f"{days} Tage", f"{days} day" if days == 1 else f"{days} days")


def _minutes(seconds):
    n = seconds // 60
    return _t(f"{n} Minute" if n == 1 else f"{n} Minuten", f"{n} minute" if n == 1 else f"{n} minutes")


def _hours(seconds):
    n = seconds // 3600
    return _t(f"{n} Stunde" if n == 1 else f"{n} Stunden", f"{n} hour" if n == 1 else f"{n} hours")


def _settings():
    """The settings in force, gathered in one place (replaceable in tests)."""
    from . import tls
    from .exchange import default_exchange_config
    from .ldap_client import last_transport, pinning

    smtp = dict(config.default_smtp_config, **_dict(config.SMTP_CONFIG_FILE))
    exchange = dict(default_exchange_config, **_dict(config.EXCHANGE_CONFIG_FILE))
    deletion = dict(config.default_deletion_config, **_dict(config.DELETION_CONFIG_FILE))
    try:
        self_signed = bool(tls.current_info()["selfSigned"])
    except Exception as e:
        log.info("HTTPS-Zertifikat fuer das Verarbeitungsverzeichnis nicht lesbar: %s", e)
        self_signed = None
    return {
        "domain": str(_dict(config.CONFIG_FILE).get("domain") or config.default_config["domain"]),
        "smtp": smtp,
        "exchange": exchange,
        "deletion": deletion,
        "selfSigned": self_signed,
        "transport": last_transport.get("kind", ""),
        "dcChecked": bool(config.LDAP_CA_FILE) or pinning(),
        "updateCheck": updatecheck.enabled(),
        "version": updatecheck.installed(),
    }


def _dict(filename):
    data = load_json(filename, {})
    return data if isinstance(data, dict) else {}


LOCATIONS = ("profile", "folderRedirection", "home")


def _folders(deletion):
    return bool(deletion.get("enabled")) and any((deletion.get(k) or {}).get("enabled") for k in LOCATIONS)


def _purposes(s):
    out = [
        _t("Konten für neue Beschäftigte anlegen", "Creating accounts for new employees"),
        _t(
            "Gruppen und Organisationseinheit von Konten ändern",
            "Changing the groups and organisational unit of accounts",
        ),
        _t("Passwörter zurücksetzen und Kontosperren aufheben", "Resetting passwords and unlocking accounts"),
        _t(
            "Konten beim Austritt deaktivieren und bei Bedarf wiederherstellen",
            "Disabling accounts when employees leave and restoring them if needed",
        ),
    ]
    if s["deletion"].get("enabled"):
        out.append(
            _t(
                "Deaktivierte Konten samt ihren Ordnern auf den Dateiservern endgültig löschen",
                "Permanently deleting disabled accounts including their folders on the file servers",
            )
            if _folders(s["deletion"])
            else _t("Deaktivierte Konten endgültig löschen", "Permanently deleting disabled accounts")
        )
    out.append(
        _t(
            "Nachweis, wer wann was geändert hat, und Fehlersuche",
            "Evidence of who changed what and when, and troubleshooting",
        )
    )
    return out


CATEGORIES = [
    [
        _t("Kontodaten", "Account data"),
        _t(
            "Name, Benutzername, E-Mail, Abteilung, Firma, Telefon, Vorgesetzter, Organisationseinheit, Gruppen, "
            "ungefähre letzte Anmeldung (nur angezeigt)",
            "Name, user name, email, department, company, phone, manager, organisational unit, groups, approximate "
            "last sign-in (only displayed)",
        ),
        _t(
            "Active Directory (keine dauerhafte Kopie im Programm)",
            "Active Directory (no permanent copy in the program)",
        ),
    ],
    [
        _t("Berichte (Änderungen)", "Reports (changes)"),
        _t(
            "Zeitpunkt, ausführende Person, Aktion, betroffenes Konto, Ergebnis; bei fehlgeschlagener Anmeldung auch "
            "der eingetippte Benutzername und die IP-Adresse. Keine Passwörter",
            "Time, acting person, action, affected account, result; for a failed sign-in also the user name typed and "
            "the IP address. No passwords",
        ),
        _t("Datenbank im Datenordner (reports.db)", "Database in the data folder (reports.db)"),
    ],
    [
        _t("Protokoll", "Log"),
        _t(
            "Meldungen des Programms, können Kontonamen oder Ordnerpfade enthalten. Keine Passwörter",
            "Messages of the program, may contain account names or folder paths. No passwords",
        ),
        _t(
            "Datenbank im Datenordner (reports.db) und Container-Protokoll",
            "Database in the data folder (reports.db) and container log",
        ),
    ],
    [
        _t("Wiederherstellungs-Einträge", "Restore entries"),
        _t(
            "Name, Benutzername, frühere Organisationseinheit und Gruppen, wann und von wem deaktiviert",
            "Name, user name, former organisational unit and groups, when and by whom disabled",
        ),
        _t("Datenbank im Datenordner (offboarding.db)", "Database in the data folder (offboarding.db)"),
    ],
    [
        _t("Anmeldesitzungen", "Sign-in sessions"),
        _t(
            "Benutzername, Rolle und Passwort der angemeldeten Person",
            "User name, role and password of the signed-in person",
        ),
        _t("nur im Arbeitsspeicher, nie auf der Festplatte", "in memory only, never on disk"),
    ],
]


# only while accounts are deleted with the program
RUNNING_DELETIONS = [
    _t("Laufende Löschungen", "Deletions in progress"),
    _t(
        "Benutzername des Administrators, Name, Benutzername und Ordnerpfade des Kontos",
        "User name of the administrator, name, user name and folder paths of the account",
    ),
    _t("Datei im Datenordner (loeschauftraege.json)", "File in the data folder (loeschauftraege.json)"),
]
DELETION_KEPT = _t(
    "nur solange die Löschung läuft, nach einer Unterbrechung höchstens 14 Tage",
    "only while the deletion is running, at most 14 days after an interruption",
)


def _categories(s):
    return [*CATEGORIES, *([RUNNING_DELETIONS] if s["deletion"].get("enabled") else [])]


def _mail_occasions(smtp):
    out = [_t("neues Konto (mit Startpasswort)", "new account (with the initial password)")]
    for key, text in (
        ("notifyPwdReset", _t("Passwort-Reset (mit neuem Passwort)", "password reset (with the new password)")),
        ("notifyOffboarding", _t("Austritt und Wiederherstellung", "leaving and restoring")),
        ("notifyUserMgmt", _t("Gruppenänderungen", "group changes")),
        ("notifyDeletion", _t("Löschung", "deletion")),
    ):
        if smtp.get(key):
            out.append(text)
    return _t(", ".join(o["de"] for o in out), ", ".join(o["en"] for o in out))


def _recipients(s):
    group = config.CUSTOM_OPERATOR_GROUP
    out = [
        _t(
            "Interne IT: Administratoren (Domänen-Admins, Administratoren) und Kontenoperatoren"
            + (f" (Konten-Operatoren, Gruppe „{group}“)" if group else " (Konten-Operatoren)"),
            "Internal IT: administrators (Domain Admins, Administrators) and account operators"
            + (f" (Account Operators, group “{group}”)" if group else " (Account Operators)"),
        )
    ]
    smtp = s["smtp"]
    if smtp.get("enabled"):
        cc = bool(str(smtp.get("ccRecipients") or "").strip())
        when = _mail_occasions(smtp)
        out.append(
            _t(
                f"Benachrichtigungs-Mails über den Mailserver {smtp.get('host')} an die ausführende Person"
                + (" und die eingetragenen CC-Empfänger" if cc else "")
                + f": {when['de']}",
                f"Notification emails via the mail server {smtp.get('host')} to the acting person"
                + (" and the configured CC recipients" if cc else "")
                + f": {when['en']}",
            )
        )
    else:
        out.append(_t("Benachrichtigungs-Mails sind ausgeschaltet", "Notification emails are switched off"))
    if s["exchange"].get("enabled"):
        out.append(
            _t(
                f"Exchange-Server {s['exchange'].get('server')} (Postfach für neue Konten)",
                f"Exchange server {s['exchange'].get('server')} (mailbox for new accounts)",
            )
        )
    if _folders(s["deletion"]):
        out.append(
            _t(
                "Eigene Dateiserver (Löschen von Profil- und Basisordnern)",
                "Your own file servers (deleting profile and home folders)",
            )
        )
    return out


def _third_country(s):
    if s["updateCheck"]:
        return _t(
            "Keine Übermittlung von Beschäftigtendaten in Drittländer. Der Server fragt einmal am Tag die öffentliche "
            "Versionsliste bei GitHub (USA) ab; dabei wird nur die IP-Adresse des Internetanschlusses übertragen "
            "(abschaltbar mit UPDATE_CHECK=false).",
            "No transfer of employee data to third countries. Once a day the server fetches the public list of "
            "versions from GitHub (USA); only the IP address of the internet connection is transferred (can be "
            "switched off with UPDATE_CHECK=false).",
        )
    return _t(
        "Keine Übermittlung in Drittländer. Das Programm stellt selbst keine Verbindung ins Internet her "
        "(die Versionsprüfung ist ausgeschaltet).",
        "No transfer to third countries. The program itself does not connect to the internet (the version check is "
        "switched off).",
    )


def _retention(s):
    audit, logs, off = config.AUDIT_RETENTION_DAYS, config.LOG_RETENTION_DAYS, config.OFFBOARD_RETENTION_DAYS
    idle, longest = _minutes(config.SESSION_IDLE_SECONDS), _hours(config.SESSION_MAX_SECONDS)
    backups = (
        _t("die letzten 10, ohne zeitliche Grenze", "the last 10, without a time limit")
        if min(audit, logs, off) <= 0
        else _t(
            f"die letzten 10, höchstens {_days(max(audit, logs, off))['de']}",
            f"the last 10, at most {_days(max(audit, logs, off))['en']}",
        )
    )
    return [
        [_t("Berichte (Änderungen)", "Reports (changes)"), _days(audit)],
        [_t("Protokoll", "Log"), _days(logs)],
        [
            _t("Wiederherstellungs-Einträge", "Restore entries"),
            _t(
                f"{_days(off)['de']} (früher, wenn das Konto wiederhergestellt oder gelöscht wird)",
                f"{_days(off)['en']} (earlier if the account is restored or deleted)",
            ),
        ],
        [
            _t("Anmeldesitzungen", "Sign-in sessions"),
            _t(
                f"bis zur Abmeldung, {idle['de']} ohne Aktivität, höchstens {longest['de']}",
                f"until sign-out, {idle['en']} without activity, at most {longest['en']}",
            ),
        ],
        [
            _t("Container-Protokoll", "Container log"),
            _t(
                "höchstens 30 MB, Älteres wird überschrieben (Vorgabe der docker-compose.yml)",
                "at most 30 MB, older entries are overwritten (default of the docker-compose.yml)",
            ),
        ],
        [_t("Sicherungen vor einem Update", "Backups before an update"), backups],
        *([[RUNNING_DELETIONS[0], DELETION_KEPT]] if s["deletion"].get("enabled") else []),
        [
            _t("Kontodaten im Active Directory", "Account data in Active Directory"),
            _t(
                "bis zur Löschung des Kontos, nach den Regeln des Unternehmens",
                "until the account is deleted, according to the company's rules",
            ),
        ],
    ]


def _dc_connection(s):
    kind = s["transport"]
    if kind == "ldap-plain":
        return _t(
            "Verbindung zum Domain Controller: UNVERSCHLÜSSELT (Port 389)",
            "Connection to the domain controller: UNENCRYPTED (port 389)",
        )
    if kind.startswith("ldap-sealed"):
        how = "Kerberos" if kind.endswith("kerberos") else "NTLM"
        return _t(
            f"Verbindung zum Domain Controller: verschlüsselt und signiert mit {how} (Port 389)",
            f"Connection to the domain controller: encrypted and signed with {how} (port 389)",
        )
    if kind == "ldaps":
        if s["dcChecked"]:
            return _t(
                "Verbindung zum Domain Controller: verschlüsselt (LDAPS), das Zertifikat wird geprüft",
                "Connection to the domain controller: encrypted (LDAPS), the certificate is checked",
            )
        return _t(
            "Verbindung zum Domain Controller: verschlüsselt (LDAPS), das Zertifikat wird nicht geprüft",
            "Connection to the domain controller: encrypted (LDAPS), the certificate is not checked",
        )
    return _t(
        "Verbindung zum Domain Controller: LDAPS oder verschlüsselt über Port 389",
        "Connection to the domain controller: LDAPS or encrypted on port 389",
    )


def _measures(s):
    lock = _minutes(config.LOGIN_LOCK_SECONDS)
    out = [
        _t(
            "Anmeldung nur mit dem persönlichen AD-Konto. Jede Aktion läuft mit den Rechten der angemeldeten Person, "
            "es gibt kein Dienstkonto",
            "Sign-in only with the personal AD account. Every action runs with the rights of the signed-in person, "
            "there is no service account",
        ),
        _t(
            "Zwei Rollen (Administrator, Kontenoperator); privilegierte Konten sind vor Offboarding und Löschung "
            "geschützt",
            "Two roles (administrator, account operator); privileged accounts are protected from offboarding and "
            "deletion",
        ),
        _t(
            f"Sperre nach {config.LOGIN_MAX_ATTEMPTS} fehlgeschlagenen Anmeldungen für {lock['de']}",
            f"Lockout after {config.LOGIN_MAX_ATTEMPTS} failed sign-ins for {lock['en']}",
        ),
        {
            True: _t(
                "Zugriff nur verschlüsselt über HTTPS (TLS 1.2/1.3), selbstsigniertes Zertifikat",
                "Access only encrypted via HTTPS (TLS 1.2/1.3), self-signed certificate",
            ),
            False: _t(
                "Zugriff nur verschlüsselt über HTTPS (TLS 1.2/1.3) mit eigenem Zertifikat",
                "Access only encrypted via HTTPS (TLS 1.2/1.3) with your own certificate",
            ),
            None: _t(
                "Zugriff nur verschlüsselt über HTTPS (TLS 1.2/1.3)", "Access only encrypted via HTTPS (TLS 1.2/1.3)"
            ),
        }[s["selfSigned"]],
        _dc_connection(s),
    ]
    if s["smtp"].get("enabled"):
        out.append(
            _t("Versand von Mails: UNVERSCHLÜSSELT (internes Relay)", "Sending emails: UNENCRYPTED (internal relay)")
            if s["smtp"].get("tlsMode") == config.SMTP_UNENCRYPTED
            else _t("Versand von Mails nur verschlüsselt (TLS)", "Emails are only sent encrypted (TLS)")
        )
    if s["deletion"].get("enabled"):
        out.append(
            _t(
                "Löschen von Konten erst nach Simulation und Bestätigung mit dem eigenen Passwort",
                "Accounts are only deleted after a simulation and confirmation with one's own password",
            )
        )
    out += [
        _t(
            "Keine Passwörter in Berichten, Datenbanken oder Protokollen",
            "No passwords in reports, databases or logs",
        ),
        _t(
            "Jede Änderung wird mit Zeitpunkt, Person und Ergebnis aufgezeichnet; nur Administratoren sehen die "
            "Berichte",
            "Every change is recorded with time, person and result; only administrators see the reports",
        ),
        _t(
            "Abgelaufene Einträge werden täglich automatisch gelöscht",
            "Expired entries are deleted automatically every day",
        ),
        _t(
            "Betrieb im eigenen Netz als Container ohne Sonderrechte, ohne Cloud, Tracking oder Telemetrie",
            "Runs in your own network as a container without special rights, without cloud, tracking or telemetry",
        ),
    ]
    return out


def _hints(s):
    """Settings the data protection officer will ask about (shown on the page, not printed)."""
    out = []
    unlimited = [
        name
        for days, name in (
            (config.AUDIT_RETENTION_DAYS, _t("Berichte", "reports")),
            (config.LOG_RETENTION_DAYS, _t("Protokoll", "log")),
            (config.OFFBOARD_RETENTION_DAYS, _t("Wiederherstellungs-Einträge", "restore entries")),
        )
        if days <= 0
    ]
    if unlimited:
        out.append(
            _t(
                f"Unbegrenzt aufbewahrt: {', '.join(n['de'] for n in unlimited)}. Die DSGVO verlangt eine Frist "
                "(Art. 5 Abs. 1 lit. e) – in der .env einstellbar.",
                f"Kept without limit: {', '.join(n['en'] for n in unlimited)}. The GDPR requires a time limit "
                "(Art. 5(1)(e)) – can be set in the .env.",
            )
        )
    if s["transport"] == "ldap-plain":
        out.append(
            _t(
                "Die Verbindung zum Domain Controller ist unverschlüsselt (LDAP_ALLOW_PLAIN).",
                "The connection to the domain controller is unencrypted (LDAP_ALLOW_PLAIN).",
            )
        )
    elif s["transport"] == "ldaps" and not s["dcChecked"]:
        out.append(
            _t(
                "Das Zertifikat des Domain Controllers wird nicht geprüft (LDAP_CERT_MODE=trust).",
                "The domain controller's certificate is not checked (LDAP_CERT_MODE=trust).",
            )
        )
    if s["selfSigned"]:
        out.append(
            _t(
                "Das HTTPS-Zertifikat ist selbstsigniert. Besser ein eigenes hochladen (Einstellungen → Zertifikat).",
                "The HTTPS certificate is self-signed. Better upload your own (Settings → Certificate).",
            )
        )
    if s["smtp"].get("enabled"):
        if s["smtp"].get("tlsMode") == config.SMTP_UNENCRYPTED:
            out.append(
                _t(
                    "Benachrichtigungs-Mails gehen unverschlüsselt an den Mailserver.",
                    "Notification emails go to the mail server unencrypted.",
                )
            )
        out.append(
            _t(
                f"Mails mit neuen Passwörtern laufen über {s['smtp'].get('host')}. Ist das ein externer Anbieter, "
                "gehört er unter „Auftragsverarbeiter“ (Vertrag nach Art. 28).",
                f"Emails with new passwords go through {s['smtp'].get('host')}. If this is an external provider, enter "
                "it under “Processors” (contract under Art. 28).",
            )
        )
    return out


def _table(head, rows):
    return {"head": head, "rows": rows}


def document(settings=None):
    """Sections of the record in order. `fields` = the administrator's additions shown there; `text`, `list`,
    `table` = filled in by the program."""
    s = settings or _settings()
    return {
        "version": s["version"],
        "domain": s["domain"],
        "hints": _hints(s),
        "sections": [
            {
                "title": _t("Verarbeitungstätigkeit", "Processing activity"),
                "text": _t(
                    f"Verwaltung von Benutzerkonten im Active Directory der Domäne {s['domain']} mit dem Programm "
                    f"SAMONBOARDING (Version {s['version']})",
                    f"Administration of user accounts in the Active Directory of the domain {s['domain']} with the "
                    f"program SAMONBOARDING (version {s['version']})",
                ),
                "fields": ["startDate", "contact"],
            },
            {
                "title": _t("Verantwortlicher und Datenschutzbeauftragter", "Controller and data protection officer"),
                "fields": ["controller", "representative", "dpo"],
            },
            {"title": _t("Zwecke der Verarbeitung", "Purposes of the processing"), "list": _purposes(s)},
            {"title": _t("Rechtsgrundlage", "Legal basis"), "fields": ["legalBasis"], "plain": True},
            {
                "title": _t("Betroffene Personen", "Data subjects"),
                "text": _t(
                    "Beschäftigte und externe Mitarbeitende mit einem Konto in der Domäne sowie die Administratoren "
                    "und Kontenoperatoren, die das Programm bedienen",
                    "Employees and external staff with an account in the domain, and the administrators and account "
                    "operators who use the program",
                ),
            },
            {
                "title": _t(
                    "Kategorien personenbezogener Daten und Speicherort", "Categories of personal data and location"
                ),
                "table": _table(
                    [_t("Daten", "Data"), _t("Inhalt", "Content"), _t("Speicherort", "Location")], _categories(s)
                ),
            },
            {
                "title": _t("Empfänger und Zugriff", "Recipients and access"),
                "list": _recipients(s),
                "fields": ["access", "processors"],
            },
            {"title": _t("Übermittlung in Drittländer", "Transfers to third countries"), "text": _third_country(s)},
            {
                "title": _t("Löschfristen", "Retention periods"),
                "table": _table([_t("Daten", "Data"), _t("Aufbewahrung", "Kept for")], _retention(s)),
                "fields": ["backups"],
            },
            {
                "title": _t(
                    "Technische und organisatorische Maßnahmen (Art. 32 DSGVO)",
                    "Technical and organisational measures (Art. 32 GDPR)",
                ),
                "list": _measures(s),
                "fields": ["measures"],
            },
            {
                "title": _t("Rechte der betroffenen Personen", "Rights of the data subjects"),
                "text": _t(
                    "Auskunft (Art. 15): Administratoren laden unter „Datenschutz“ alles herunter, was das Programm "
                    "über ein Konto gespeichert hat. Berichtigung (Art. 16): direkt im Active Directory. Löschung "
                    "(Art. 17): Konto im Active Directory löschen; Einträge in den Berichten bleiben als Nachweis bis "
                    "zum Ende ihrer Frist.",
                    "Access (Art. 15): administrators download everything the program has stored about an account "
                    "under “Data protection”. Rectification (Art. 16): directly in Active Directory. Erasure (Art. "
                    "17): delete the account in Active Directory; entries in the reports remain as evidence until the "
                    "end of their retention period.",
                ),
            },
            {
                "title": _t("Weitere Angaben", "Further information"),
                "fields": ["dpia", "worksCouncil", "review", "remarks"],
            },
        ],
    }
