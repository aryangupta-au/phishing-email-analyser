"""RFC 822 / MIME parsing of .eml files using only the standard library."""
from __future__ import annotations
import hashlib
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from ..analysis.headers import parse_authentication_results
from ..analysis.urls import extract_urls
from ..domain.domains import domain_of_address
from ..domain.models import AttachmentInfo, ParsedEmail


class MalformedEmailError(ValueError):
    """Raised when a message cannot be treated as an email at all."""


def _header(msg, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value is not None else ""


def parse_email_bytes(data: bytes) -> ParsedEmail:
    if not data or not data.strip():
        raise MalformedEmailError("empty message")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # parser is lenient; guard anyway
        raise MalformedEmailError(f"unparseable message: {exc}") from exc

    headers: dict[str, list[str]] = {}
    for name, value in msg.items():
        headers.setdefault(name.lower(), []).append(str(value).strip())
    if not headers:
        raise MalformedEmailError("no headers found")

    from_display, from_address = parseaddr(_header(msg, "From"))
    if not from_address:
        raise MalformedEmailError("missing From header")
    _, reply_to = parseaddr(_header(msg, "Reply-To"))
    _, return_path = parseaddr(_header(msg, "Return-Path"))

    auth: dict[str, str] = {}
    for value in headers.get("authentication-results", []):
        auth.update(parse_authentication_results(value))
    if "spf" not in auth:
        for value in headers.get("received-spf", []):
            first = value.split()[0].lower() if value.split() else ""
            if first:
                auth["spf"] = first

    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if disposition == "attachment" or filename:
                payload = part.get_payload(decode=True) or b""
                attachments.append(AttachmentInfo(
                    filename=filename or "unnamed",
                    content_type=part.get_content_type(),
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest()))
            elif part.get_content_type() == "text/plain":
                body_text_parts.append(part.get_content())
            elif part.get_content_type() == "text/html":
                body_html_parts.append(part.get_content())
    else:
        content = msg.get_content() if msg.get_content_type().startswith("text/") else ""
        if msg.get_content_type() == "text/html":
            body_html_parts.append(content)
        else:
            body_text_parts.append(content)

    body_text = "\n".join(body_text_parts)
    body_html = "\n".join(body_html_parts)
    to_addresses = [addr for _, addr in
                    (parseaddr(a) for a in _header(msg, "To").split(",")) if addr]

    return ParsedEmail(
        message_id=_header(msg, "Message-ID").strip("<>"),
        subject=_header(msg, "Subject"),
        from_address=from_address.lower(),
        from_display=from_display,
        from_domain=domain_of_address(from_address),
        reply_to=reply_to.lower(),
        reply_to_domain=domain_of_address(reply_to),
        return_path=return_path.lower(),
        to_addresses=to_addresses,
        date=_header(msg, "Date"),
        headers=headers,
        received_hops=headers.get("received", []),
        auth_results=auth,
        body_text=body_text,
        body_html=body_html,
        urls=extract_urls(body_text, body_html),
        attachments=attachments,
    )


def parse_email_file(path: str) -> ParsedEmail:
    with open(path, "rb") as fh:
        return parse_email_bytes(fh.read())
