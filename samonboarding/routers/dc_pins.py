# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Trusted DC certificates (administrators only): list the pinned ones, approve or discard a waiting DC.
Resetting a pinned certificate is deliberately not possible here - only on the server (dc_pins command line):
whoever takes over an administrator's session must not be able to swap the DC's certificate."""

import re

from fastapi import APIRouter, Depends, HTTPException

from .. import config, dc_pins
from ..ldap_client import last_transport, pinning
from ..models import DcPinDecisionModel
from ..permissions import require_admin
from ..sessions import get_current_user

router = APIRouter()


def _admin(user):
    require_admin(user, "Nur Administratoren dürfen die DC-Zertifikate verwalten.")


BROKEN = (
    "Die Datei der gemerkten DC-Zertifikate (data/dc-zertifikate.json) ist nicht lesbar - Anmeldungen werden "
    "abgelehnt, bis sie auf dem Server zurückgesetzt ist: docker compose exec samonboarding python -m "
    "samonboarding.dc_pins reset"
)
FINGERPRINT = re.compile(r"[0-9a-fA-F]{64}")


@router.get("/api/dc-pins")
def list_dc_pins(user: dict = Depends(get_current_user)):
    _admin(user)
    try:
        pins, waiting = dc_pins.list_pins(), [dict(p, host=h) for h, p in sorted(dc_pins.pending().items())]
    except dc_pins.PinStoreError:
        raise HTTPException(status_code=500, detail=BROKEN) from None
    for p in waiting:
        p.pop("der", None)
    return {
        "status": "success",
        "mode": "verify" if config.LDAP_CA_FILE else config.LDAP_CERT_MODE,
        "pinning": pinning(),
        "transport": last_transport.get("kind", ""),
        "pins": pins,
        "pending": waiting,
    }


@router.post("/api/dc-pins/decide")
def decide_dc_pin(data: DcPinDecisionModel, user: dict = Depends(get_current_user)):
    """Approve exactly the certificate the administrator was shown (its fingerprint is part of the request), or
    discard the waiting entry."""
    _admin(user)
    actor = user.get("username", "-")
    if data.action == "approve" and not FINGERPRINT.fullmatch(data.fingerprint or ""):
        # only exactly the certificate the administrator compared - never "whatever waits at this moment"
        raise HTTPException(status_code=400, detail="Zum Freigeben fehlt der Fingerabdruck des Zertifikats.")
    if data.action == "discard":
        if not dc_pins.discard(data.host, actor):
            raise HTTPException(status_code=404, detail="Für diesen Eintrag wartet nichts auf Freigabe.")
        return {"status": "success"}
    if not dc_pins.approve(data.host, actor, data.fingerprint):
        raise HTTPException(
            status_code=409,
            detail="Nicht freigegeben: Der Eintrag wartet nicht mehr oder das Zertifikat hat sich inzwischen "
            "geändert. Bitte die Seite neu laden und den Fingerabdruck erneut vergleichen.",
        )
    return {"status": "success"}
