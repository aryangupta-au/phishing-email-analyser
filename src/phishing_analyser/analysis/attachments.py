"""Attachment risk analysis based on names, types and hashes only.

Attachment bytes are hashed for identification and never executed,
extracted or opened.
"""
from __future__ import annotations
from ..domain.brands import (ARCHIVE_EXTENSIONS, DOCUMENT_EXTENSIONS,
                             EXECUTABLE_EXTENSIONS, MACRO_EXTENSIONS)
from ..domain.models import AttachmentInfo, Finding
from ..domain.scoring import make_finding

SAFE_CONTENT_TYPES = {
    "application/pdf", "text/plain", "text/csv", "image/png", "image/jpeg",
    "image/gif",
}


def analyse_attachment(att: AttachmentInfo) -> list[Finding]:
    findings: list[Finding] = []
    exts, ext = att.extensions, att.extension
    ev = att.filename
    if len(exts) >= 2 and exts[-2] in DOCUMENT_EXTENSIONS and ext in (
            EXECUTABLE_EXTENSIONS | MACRO_EXTENSIONS | ARCHIVE_EXTENSIONS | {"html", "htm"}):
        findings.append(make_finding(
            "attachment_double_extension", "attachment", 35,
            "Double file extension",
            f"'{att.filename}' looks like a document but ends in .{ext}; "
            "Windows may hide the real extension.", ev))
    if ext in EXECUTABLE_EXTENSIONS:
        findings.append(make_finding(
            "attachment_executable", "attachment", 35,
            "Executable attachment",
            f".{ext} attachments can run code directly and are blocked by "
            "most mail gateways.", ev))
    if ext in MACRO_EXTENSIONS:
        findings.append(make_finding(
            "attachment_macro_office", "attachment", 25,
            "Macro-enabled Office attachment",
            f".{ext} files can carry VBA macros, a common malware "
            "delivery method.", ev))
    if ext in ("iso", "img"):
        findings.append(make_finding(
            "attachment_disk_image", "attachment", 25,
            "Disk-image attachment",
            "ISO/IMG attachments bypass some scanners and mount as drives.", ev))
    elif ext in ARCHIVE_EXTENSIONS:
        findings.append(make_finding(
            "attachment_archive", "attachment", 15,
            "Archive attachment",
            "Archives can hide executable payloads from gateway scanning.", ev))
    if ext in ("html", "htm", "svg"):
        findings.append(make_finding(
            "attachment_html", "attachment", 20,
            "HTML attachment",
            "HTML attachments are a common credential-harvesting trick "
            "that opens a fake sign-in page locally.", ev))
    if ext in DOCUMENT_EXTENSIONS and att.content_type not in SAFE_CONTENT_TYPES             and not att.content_type.startswith("application/vnd.openxmlformats"):
        findings.append(make_finding(
            "attachment_type_mismatch", "attachment", 15,
            "Attachment type does not match its extension",
            f"'{att.filename}' claims to be a document but is sent as "
            f"{att.content_type}.", ev))
    if att.size == 0:
        findings.append(make_finding(
            "attachment_empty", "attachment", 3,
            "Empty attachment", "The attachment contains no bytes.", ev))
    return findings


def analyse_attachments(attachments: list[AttachmentInfo]) -> list[Finding]:
    findings: list[Finding] = []
    for att in attachments:
        findings.extend(analyse_attachment(att))
    if len(attachments) >= 4:
        findings.append(make_finding(
            "attachment_many", "attachment", 5,
            "Many attachments",
            f"{len(attachments)} attachments is unusual for routine mail."))
    return findings
