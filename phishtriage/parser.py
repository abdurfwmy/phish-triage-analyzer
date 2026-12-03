"""Parse a raw .eml file into a ParsedEmail (headers, bodies, attachments)."""
from __future__ import annotations
import hashlib
from email import message_from_bytes
from email.message import Message
from email.utils import parseaddr, getaddresses

from .models import ParsedEmail, Attachment


def _domain(addr: str) -> str:
    return addr.split("@", 1)[1].lower().strip(">") if "@" in addr else ""


def _header(msg: Message, name: str) -> str:
    v = msg.get(name, "")
    return str(v).replace("\r", " ").replace("\n", " ").strip()


def parse_email(raw: bytes) -> ParsedEmail:
    msg = message_from_bytes(raw)

    from_display, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to = parseaddr(msg.get("Reply-To", ""))
    _, return_path = parseaddr(msg.get("Return-Path", ""))

    pe = ParsedEmail(
        from_display=from_display.strip(),
        from_addr=from_addr.lower(),
        from_domain=_domain(from_addr),
        reply_to=reply_to.lower(),
        return_path=return_path.lower(),
        to=", ".join(a for _, a in getaddresses(msg.get_all("To", []))),
        subject=_header(msg, "Subject"),
        date=_header(msg, "Date"),
        auth_results=" ".join(str(h) for h in msg.get_all("Authentication-Results", [])),
        received=[str(h).replace("\n", " ").strip() for h in msg.get_all("Received", [])],
    )

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = str(part.get("Content-Disposition", ""))
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""

        if filename or "attachment" in disp.lower():
            pe.attachments.append(Attachment(
                filename=filename or "(unnamed)",
                content_type=ctype,
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            ))
        elif ctype == "text/plain":
            pe.text_body += payload.decode(part.get_content_charset() or "utf-8", "replace")
        elif ctype == "text/html":
            pe.html_body += payload.decode(part.get_content_charset() or "utf-8", "replace")

    return pe


def parse_file(path: str) -> ParsedEmail:
    with open(path, "rb") as fh:
        return parse_email(fh.read())
