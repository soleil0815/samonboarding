# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMONBOARDING-Autoren
"""Pydantic models for the API requests."""

from typing import Literal

from pydantic import BaseModel


class LoginModel(BaseModel):
    username: str
    password: str


class SmtpConfigModel(BaseModel):
    enabled: bool
    displayName: str
    host: str
    port: int
    username: str
    password: str
    fromEmail: str
    ccRecipients: str
    tlsMode: str
    notifyOffboarding: bool
    notifyPwdReset: bool
    notifyUserMgmt: bool
    notifyDeletion: bool = False


class OffboardingConfigModel(BaseModel):
    sourceOus: list[str]
    targetOu: str


class ExchangeConfigModel(BaseModel):
    enabled: bool = False
    server: str = ""
    port: int = 443
    ssl: bool = True
    verifyCert: bool = True
    auth: str = "negotiate"
    database: str = ""
    domainController: str = ""


class PwdResetConfigModel(BaseModel):
    sourceOus: list[str]


class UserMgmtConfigModel(BaseModel):
    sourceOus: list[str]
    targetOus: list[str]
    groupOus: list[str]


class DeletionLocationModel(BaseModel):
    enabled: bool = False
    roots: list[str] = []
    useAdAttr: bool = True
    suffixes: list[str] = []
    takeOwnership: bool = False


class DeletionConfigModel(BaseModel):
    enabled: bool
    disabledOu: str
    profile: DeletionLocationModel
    folderRedirection: DeletionLocationModel
    home: DeletionLocationModel


class DeletionSimulateModel(BaseModel):
    userDn: str


class DeletionExecuteModel(BaseModel):
    userDn: str
    planId: str
    confirmSam: str
    password: str = ""


class DeletionBatchSimulateModel(BaseModel):
    userDns: list[str]


class DeletionBatchExecuteModel(BaseModel):
    planId: str
    confirmCount: int
    password: str = ""


class OffboardActionModel(BaseModel):
    userDn: str


class RestoreModel(BaseModel):
    targetOu: str = ""


class OffboardBatchModel(BaseModel):
    userDns: list[str]


class PwdResetActionModel(BaseModel):
    userDn: str
    mode: str
    newPassword: str
    forceChange: bool
    unlockAccount: bool


class MoveUserActionModel(BaseModel):
    userDn: str
    targetOu: str


class UpdateUserGroupsModel(BaseModel):
    userDn: str
    addGroupDns: list[str]
    removeGroupDns: list[str]


class OnboardModel(BaseModel):
    firstName: str
    lastName: str
    templateId: int
    customMail: str = ""
    # random key per form fill: a repeated request (lost answer) returns the first result instead of a second account
    requestKey: str = ""


def clean_ou_list(values):
    out, seen = [], set()
    for value in values:
        ou = str(value).strip()
        if ou and ou.lower() not in seen:
            seen.add(ou.lower())
            out.append(ou)
    return out


class ReportsDeleteModel(BaseModel):
    kind: str  # "audit" (changes) or "log" (program log)
    olderThanDays: int = 0  # 0 = all entries
    password: str = ""


class CertUploadModel(BaseModel):
    # File contents Base64-encoded: either pfx (+ password) or cert + key (+ chain, password for the key)
    pfx: str = ""
    cert: str = ""
    key: str = ""
    chain: str = ""
    password: str = ""


class CertSelfSignedModel(BaseModel):
    names: list[str] = []


class DcPinDecisionModel(BaseModel):
    host: str
    fingerprint: str = ""
    action: Literal["approve", "discard"] = "approve"


class ProcessingRecordModel(BaseModel):
    revision: int = 0
    values: dict[str, str] = {}


class PeopleSearchModel(BaseModel):
    q: str = ""


class DiagnoseModel(BaseModel):
    # what the browser reports about itself (user agent, language, appearance, window size) - optional
    browser: dict = {}
