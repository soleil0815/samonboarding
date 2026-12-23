# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Data protection in the UI: show retention periods (public), data access request under Art. 15 GDPR and the record of
processing activities under Art. 30 GDPR (admins only)."""

from fastapi import APIRouter, Depends, HTTPException

from .. import config, privacy, processing_record
from ..audit import actor_name, audit
from ..models import ProcessingRecordModel
from ..permissions import require_admin
from ..sessions import get_current_user

router = APIRouter()


@router.get("/api/privacy-info")
def privacy_info():
    """Settings only, no personal data - therefore available before login as well."""
    return {
        "auditDays": config.AUDIT_RETENTION_DAYS,
        "logDays": config.LOG_RETENTION_DAYS,
        "offboardDays": config.OFFBOARD_RETENTION_DAYS,
        "sessionIdleMinutes": config.SESSION_IDLE_SECONDS // 60,
    }


@router.get("/api/privacy/report")
def privacy_report(sam: str = "", user: dict = Depends(get_current_user)):
    require_admin(user, "Nur Administratoren dürfen eine Datenschutz-Auskunft erstellen.")
    sam = sam.strip()
    if not sam or len(sam) > 256:
        raise HTTPException(status_code=400, detail="Bitte einen Benutzernamen (sAMAccountName) angeben.")
    report = privacy.subject_report(sam)
    audit(
        actor_name(user),
        "privacy-report",
        sam,
        auditEntries=len(report["auditEntries"]),
        logEntries=len(report["logEntries"]),
        records=len(report["offboardingRecords"]),
    )
    return report


RECORD_MSG = "Nur Administratoren dürfen das Verarbeitungsverzeichnis bearbeiten."


@router.get("/api/privacy/record")
def get_processing_record(user: dict = Depends(get_current_user)):
    """The administrator's additions and everything the program fills in from the settings in force right now."""
    require_admin(user, RECORD_MSG)
    return {"fields": processing_record.FIELDS, **processing_record.load(), "document": processing_record.document()}


@router.post("/api/privacy/record")
def save_processing_record(data: ProcessingRecordModel, user: dict = Depends(get_current_user)):
    require_admin(user, RECORD_MSG)
    try:
        saved = processing_record.save(data.values, data.revision)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    except processing_record.Conflict:
        raise HTTPException(
            status_code=409,
            detail="Inzwischen hat jemand anderes das Verarbeitungsverzeichnis gespeichert. Bitte die eigenen "
            "Änderungen kopieren, die Seite neu laden und erneut eintragen.",
        ) from None
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Das Verarbeitungsverzeichnis konnte nicht gespeichert werden. Bitte Speicherplatz und Rechte des "
            "Datenordners prüfen.",
        ) from None
    audit(actor_name(user), "processing-record-save")
    return {"revision": saved["revision"], "savedAt": saved["savedAt"], "values": saved["values"]}
