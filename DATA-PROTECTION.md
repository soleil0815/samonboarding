# SAMONBOARDING – Data protection (GDPR)

[Deutsche Fassung](DATENSCHUTZ.de.md)

This document describes the personal data SAMONBOARDING processes: where it is kept, how long it is retained and which technical measures are built in. Use it as the basis for your entry in the **record of processing activities** (Art. 30 GDPR).

> **Important:** Software on its own is never "GDPR compliant". What has to comply is the *processing* by the controller, which is you. SAMONBOARDING provides the technical side: data minimisation, storage limitation, no transfer to third parties, access control and subject access. The organisational points in [section 6](#6-what-you-still-have-to-do-as-the-controller) remain your job. This is not legal advice. Agree the use of the tool with your data protection officer.

---

## 1. Summary

| Question | Answer |
|---|---|
| Purpose | Creating, changing, disabling, restoring and deleting user accounts in your own Active Directory |
| Legal basis (typical) | Art. 6(1)(b) GDPR / national employment law (Germany: § 26 BDSG). Reports: Art. 6(1)(f) and Art. 32 GDPR (accountability and security) |
| Where does data go? | Within your own network: the container, domain controller, file servers, Exchange. Plus your SMTP server, possibly at an external mail provider |
| Third parties / third countries | **No personal data.** No cloud, no CDNs, no Google Fonts, no telemetry. The only outgoing connection: about once a day (after every start, after a failure at most every 6 hours) the server fetches the public list of versions from GitHub (`api.github.com`, USA). Nothing is sent along (no version, no identifier, no accounts); GitHub sees the IP address of your internet connection and that a SAMONBOARDING asks. Switched off with `UPDATE_CHECK=false` |
| Internet access | Not needed. The application connects to the DC, file servers, your SMTP and Exchange servers and – only for the version check, which can be switched off – once a day to GitHub. Without internet only the note about new versions is missing. If you want to shield the container further, restrict its outgoing traffic in the firewall of the host, router or Synology |
| Retention | Reports (changes) 365 days, log 90 days, restore entries 180 days (configurable), then deleted automatically. Delete manually under *Reports* |
| Connection | HTTPS only (TLS 1.2/1.3). Sessions end on sign-out, after 30 minutes of inactivity, after 12 hours at the latest, or on restart |
| Cookies | One strictly necessary session cookie only. No tracking, so no consent banner is needed |

---

## 2. What data is processed

**Data subjects:** employees whose accounts are managed, and the administrators and operators who use the application.

| Data | Where | Purpose |
|---|---|---|
| Account data in AD (name, user name, e-mail, department, company, phone, manager, OU, groups; in the offboarding list also the approximate last logon `lastLogonTimestamp` – only displayed, never stored or logged; the home page receives only counts from it, no names) | **In Active Directory**, not in the application. SAMONBOARDING only reads and writes it there | Account management |
| Reports – changes: time, acting user, action, target account (DN), result, error message if any; for a failed sign-in also the user name typed and the IP address of the computer it came from. **No passwords** | `data/reports.db` (SQLite, table `audit`) | Accountability, security |
| Reports – log: program messages from level *Info* upwards (e.g. connection errors); may contain account names or paths. **No passwords, no per-request IP addresses** | `data/reports.db` (table `applog`) | Operation, troubleshooting |
| Restore entries: user name, name, previous OU, groups, whether enabled, when and by whom offboarded; after a deletion attempt that removed folders but not the account, also those folder paths. **No passwords** | `data/offboarding.db` (SQLite) | Undoing an accidental offboarding |
| Sign-in session including the signed-in admin's password (needed to bind to the DC with their own rights) | **Memory only**, never written to disk. Gone after sign-out, 30 minutes of inactivity or restart | Access with the user's own rights |
| Configuration (SMTP account, templates, OUs) | `data/*.json` | Operation |
| Details in the record of processing: controller, data protection officer, contact, people with access and the other texts entered by you | `data/verarbeitungsverzeichnis.json` (administrators only), until they are changed; not in the diagnostic package | Record under Art. 30 |
| Reference list: path (DN) and objectGUID of the OUs and groups chosen in the settings and templates. **No accounts, no personal data** | `data/verweise.json` | Notice when an OU/group was renamed, moved or deleted in AD |
| Trusted DC certificates: certificate (CA or DC), name and address of the DC, fingerprint, validity, when first and last seen; DNS names of the domain controllers; waiting DCs. **No accounts, no personal data, no passwords** | `data/dc-zertifikate.json` (until reset with `dc_pins reset`) | Recognising that it really is your own DC answering (protects the passwords at sign-in) |
| Account lists of the modules and AD structure (names/DNs for the pickers) (cache, so that switching between pages is fast) | **In memory only**, per session; invalid after 60 seconds and removed on the next access, cleared immediately on every change, on sign-out and on restart. **No copy in a database** | Operation |
| Running and finished deletions (account name, user name, DN, result per folder) so that the page finds them again | **In memory only**, visible only to the administrator who started them; removed one hour after finishing, on *Hide result* (together with the admin's older finished deletions) and on restart. While a deletion runs it keeps the starting admin's sign-in in memory (also after sign-out) and drops it when it ends. The sign-in and the results are **never on disk** | Deleting accounts |
| Result of a new account (user name, UPN, e-mail, initial password) per form fill, so that a form sent again after a lost answer does not create a second account | **In memory only**, 15 minutes; the password is given back only to the same session. **Never on disk** | Onboarding |
| Deletions in progress: admin's user name, account name, user name, DN, objectGUID and planned folder paths, whether deleting has begun. **No passwords** | `data/loeschauftraege.json`, only while the deletion runs (removed when it ends). If the program stops during a deletion, the next start records it as interrupted in the reports and keeps it for the admin's notice until *Hide result*, at most 14 days | Noticing a deletion interrupted by a restart |
| Partially restored offboarding (an account operator restored it, groups only an administrator may assign are left): when and by whom, the chosen OU and the remaining groups | `data/offboarding.db`, in the restore entry (same retention) | An administrator can finish the restore |
| Notification mails (for onboarding and password reset they contain the new password) | Your own mail server, mailbox of the acting employee | Handing over credentials |
| Language setting DE/EN, appearance (light/dark/system), the last version read in News and the time of the last activity (for sign-out when idle); for the current tab only, the note that the session has ended | Browser `localStorage` and `sessionStorage`. **No data from the AD** | Usability |
| Container log (errors, notices) | Docker log, rotated (3 × 10 MB) | Operation / troubleshooting |
| Diagnostic package (only when an administrator asks for it): version, settings, response times, warnings and errors – **anonymised** (names, OUs, groups, servers, IP and e-mail addresses, shares replaced by placeholders; the mapping is not stored). **No passwords, no tokens** | Downloaded, not stored and never sent anywhere; from the command line in `data/diagnose/` (delete when no longer needed). Its creation is recorded in the reports | Troubleshooting, support |

---

## 3. Retention and automatic deletion

| Data | Default | Setting (`.env`) |
|---|---|---|
| Reports – changes | 365 days | `AUDIT_RETENTION_DAYS=365` |
| Reports – log | 90 days | `LOG_RETENTION_DAYS=90` |
| Restore entries | 180 days after offboarding | `OFFBOARD_RETENTION_DAYS=180` |
| Sessions | Sign-out, 30 minutes of inactivity, 12 hours at the latest, or restart | `SESSION_IDLE_MINUTES=30`, `SESSION_MAX_HOURS=12` |
| Container log | max. 30 MB, older output is overwritten | `logging:` in docker-compose.yml |

- Clean-up runs **at start-up and then once a day**. Older entries are removed permanently; the database overwrites deleted entries (`secure_delete`), so they cannot be recovered.
- **Delete manually:** administrators can delete changes or log entries early in the interface under **Reports** (older than 30/90/180 days, or everything), confirmed with their own password. The deletion itself is recorded.
- An `audit.log` from older versions is imported into the database on first start and then deleted.
- `0` means *unlimited*. This is not recommended under the storage limitation principle (Art. 5(1)(e) GDPR).
- A restore entry is also removed immediately when the account is restored or deleted, or when an administrator discards it. The interface shows the retention period above the list.
- To clean up immediately (for example after shortening a period):
  ```bash
  docker compose exec samonboarding python -m samonboarding.privacy bereinigen
  ```
- **Backups:** if you back up `data/`, the retention periods apply to the backups as well. Plan backup retention to match. Before every version change the program itself creates a backup in `data/backups/` (readable only by the program user) and keeps only the last 10. These backups also contain reports, log and restore entries (`offboarding.db`): the daily clean-up deletes them once they are older than the longest retention period (then everything in them has expired); if a period is `0`, they are kept. Older backups in `backups/` next to the `docker-compose.yml` come from `update.sh` up to version 1.48 and can be deleted after checking.

---

## 4. Technical and organisational measures (Art. 32 GDPR) – what is built in

**Access control**
- The application does not run as root in the container but as its own user without special rights; only this user can read `data/`.
- Sign-in with an AD account only. Every action runs with the signed-in user's own rights on the DC, not with a service account.
- Roles: operator or administrator. Deleting and discarding are reserved for administrators, and the server enforces this.
- Privileged accounts (members of Domain, Schema and Enterprise Admins, Administrators, the operator groups including `CUSTOM_OPERATOR_GROUP`, Cert Publishers, Group Policy Creator Owners, Key Admins and Enterprise Key Admins, plus the built-in Administrator and `krbtgt`) are protected against offboarding and deletion.
- An administrator removed from the administrator groups in the AD loses the administrator functions within 5 minutes, even in an open session.
- Lock-out after repeated failed sign-ins (default 5 attempts / 5 minutes).
- The session cookie uses `HttpOnly`, `SameSite=Strict` and `Secure`, and ends when the browser closes. Sessions are held in memory only and end after 30 minutes of inactivity (server and interface).

**Transmission**
- LDAPS to the DC. With `LDAP_CA_FILE` the certificate is verified. If the DC has no certificate, port 389 is used, encrypted with Kerberos (AES; the DC proves its identity; the ticket is held in memory only while the connection is set up and then destroyed; the generated Kerberos configuration contains no secrets) or otherwise NTLM (sign and seal). Never clear text. Both are weaker than TLS: someone who records the traffic can try to crack the recorded NTLM exchange offline, and anyone who later learns the signed-in admin's password can decrypt recorded sessions (no forward secrecy). Once LDAPS has worked for a DC, the application never falls back to 389 for it (until the next restart). A certificate on the DC (LDAPS) is therefore recommended. Unencrypted LDAP is forbidden by default (`LDAP_ALLOW_PLAIN=false`).
- SMB to the file server is signed. It is encrypted when the file server requires it, which you can enable on the share (`Set-SmbShare -EncryptData $true` or `smb encrypt = required`).
- SMTP with STARTTLS or TLS. In *Auto* mode STARTTLS is used; if the server does not offer it, **nothing** is sent (also when an attacker suppresses STARTTLS). Unencrypted sending is only possible with the explicitly chosen mode *Without encryption* for an internal relay – and then never with an SMTP password.
- **HTTPS only** (TLS 1.2/1.3, modern ciphers). There is no HTTP port. Your own certificate (upload in the interface under *Certificate*, or files in `data/tls/`), otherwise self-signed; with your own certificate HSTS is sent as well.

**Data minimisation**
- No passwords in the reports, the databases or the container log. Individual requests (IP addresses) are not logged; only a failed sign-in records the IP address it came from (accountability, detecting password guessing).
- No copy of the AD data. The application stores only what it needs for accountability and restore.

**Separation from the internet**
- No external resources. A Content Security Policy header forbids the browser to contact other servers.
- No CDNs, no telemetry. The only internet connection is the server's daily version check at GitHub: a plain fetch of the public list of versions with nothing sent along, switched off with `UPDATE_CHECK=false`. IPv6 is disabled for the container network.
- Security headers: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`.

**Storage limitation**
- Automatic deletion after the retention periods ([section 3](#3-retention-and-automatic-deletion)).

**Accountability**
- The reports (changes) record time (local time with time zone), user, action and result; only administrators can view them.

**Safe deletion**
- Deletion only after a simulation and confirmation with your own password.
- Offboarding can be undone.

---

## 5. Data subject rights

**Access (Art. 15):** administrators can download everything SAMONBOARDING itself has stored about an account, meaning changes, matching log entries and restore entries, as a JSON file under *Data protection* in the interface. The download is recorded in the reports. Alternatively, use this command:

```bash
docker compose exec samonboarding python -m samonboarding.privacy auskunft jdoe > access-jdoe.json
```

The search is a text search for the user name. Review the result before handing it out and redact entries about other people. Account data in AD is not included; export it from AD as usual.

**Rectification (Art. 16):** correct the data directly in AD, for example in SAMONBOARDING's user management.

**Erasure (Art. 17):** the deletion function removes the AD account, the profile and home folders, and the restore entry. Report entries are kept until their retention period ends (or until they are deleted manually under *Reports*), because they serve accountability (cf. Art. 17(3)). Decide with your DPO whether this balance suits you; the period can be shortened.

---

## 6. What you still have to do as the controller

- [ ] **Record of processing activities** (Art. 30): fill in the form under *Settings → Record of processing*, save and print it (see below).
- [ ] **Set and document retention periods** (deletion concept). Adjust the defaults if needed, including for backups of `data/`.
- [ ] **Involve the works council**, if you have one. The reports record what administrators do, which in Germany can count as technical monitoring of performance or behaviour (§ 87(1) no. 6 BetrVG).
- [ ] **Upload your own certificate** under *Certificate* (instead of the self-signed one) and leave `LDAP_ALLOW_PLAIN` at `false`.
- [ ] **Restrict access to `data/`** (`chmod 700 data`). Among other things, it holds the SMTP password in plain text.
- [ ] **Weigh up passwords in mails:** onboarding and password-reset mails contain the new password. If they only go internally to the acting employee, this is usually acceptable. Alternatively, leave SMTP disabled and use the PDF or the copy function.
- [ ] **Permissions:** delegate operators only to the OUs they need.
- [ ] **External mail provider** for the notifications? Then conclude or check a data processing agreement (Art. 28) with the provider and list it as a recipient in the record of processing activities.
- [ ] Agree the use of the tool with your **data protection officer**.

### Record of processing activities: the form in the program

*Settings → Record of processing* (administrators only) replaces the former template in this place:

- **The program fills in**, always from the current settings: purposes, data subjects, categories of data and where they are kept, recipients, third countries, retention periods, technical and organisational measures, rights of the data subjects.
- **You add**: controller, data protection officer, contact, people with access, processors and your own backups, and if needed the legal basis (a suggestion is already there), impact assessment, works council and remarks.
- **Print / PDF** gives you the finished document with lines for the signatures. Anything still missing is marked in it.

The form is not legal advice; please have the data protection officer check it.
