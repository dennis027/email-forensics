"""RFC 822 / MIME (.eml) parsing using the stdlib email package."""
from email import policy
from email.parser import BytesParser

from .base import EmailParseError, ParsedAttachment, ParsedEmail, unfold

# compat32 keeps raw header values (no RFC 2047 decode surprises) for forensics;
# we decode separately where a human-readable value is useful.
_RAW = BytesParser(policy=policy.compat32)
_DEC = BytesParser(policy=policy.default)


def _decode_header(value):
    from email.header import decode_header, make_header

    try:
        return str(make_header(decode_header(value)))
    except Exception:  # malformed encoded-words are common in phishing
        return str(value)


def _part_payload(part):
    try:
        return part.get_payload(decode=True) or b""
    except Exception:
        return b""


def _part_text(part):
    payload = _part_payload(part)
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def parse_eml(data: bytes) -> ParsedEmail:
    if not data or not data.strip():
        raise EmailParseError("Empty file")
    try:
        msg = _RAW.parsebytes(data)
    except Exception as exc:  # pragma: no cover - stdlib parser is very lenient
        raise EmailParseError(f"Unable to parse message: {exc}") from exc
    if not msg.keys():
        raise EmailParseError("No RFC 822 headers found; is this really an .eml file?")

    headers = [(k, unfold(_decode_header(v) if k.lower() in ("subject", "from", "to", "cc", "reply-to") else v))
               for k, v in msg.items()]
    parsed = ParsedEmail(headers=headers, raw_bytes=data)

    text_parts, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disposition = (part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()
        if filename:
            filename = _decode_header(filename)

        is_attachment = "attachment" in disposition or bool(filename)
        if ctype == "message/rfc822":
            # Embedded message: keep as an attachment so it can be hashed / re-analyzed.
            inner = part.get_payload()
            payload = inner[0].as_bytes() if isinstance(inner, list) and inner else _part_payload(part)
            parsed.attachments.append(ParsedAttachment(filename or "embedded.eml", ctype, payload))
            continue
        if not is_attachment and ctype == "text/plain":
            text_parts.append(_part_text(part))
        elif not is_attachment and ctype == "text/html":
            html_parts.append(_part_text(part))
        elif is_attachment or not ctype.startswith("text/"):
            parsed.attachments.append(ParsedAttachment(filename or "", ctype, _part_payload(part)))

    parsed.body_text = "\n".join(text_parts)
    parsed.body_html = "\n".join(html_parts)
    return parsed
