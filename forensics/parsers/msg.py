"""Outlook .msg (CFB/OLE2) parsing via extract-msg."""
import io

from .base import EmailParseError, ParsedAttachment, ParsedEmail, unfold

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _to_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def parse_msg(data: bytes) -> ParsedEmail:
    import extract_msg

    if not data.startswith(OLE_MAGIC):
        raise EmailParseError("Not an Outlook .msg file (missing OLE2 signature)")
    try:
        msg = extract_msg.openMsg(io.BytesIO(data), strict=False)
    except Exception as exc:
        raise EmailParseError(f"Unable to parse .msg: {exc}") from exc

    try:
        headers = []
        # PR_TRANSPORT_MESSAGE_HEADERS: only present on messages that were actually received.
        header_obj = getattr(msg, "header", None)
        if header_obj is not None and len(header_obj.keys()):
            headers = [(k, unfold(v)) for k, v in header_obj.items()]
        else:
            # Draft / unsent message: synthesize what MAPI properties give us.
            for name, value in (("From", msg.sender), ("To", msg.to), ("Cc", msg.cc),
                                ("Subject", msg.subject), ("Date", msg.date), ("Message-ID", msg.messageId)):
                if value:
                    headers.append((name, unfold(value)))

        parsed = ParsedEmail(headers=headers)
        parsed.body_text = _to_text(msg.body)
        try:
            parsed.body_html = _to_text(msg.htmlBody)
        except Exception:
            parsed.body_html = ""

        for att in msg.attachments:
            name = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or ""
            mimetype = getattr(att, "mimetype", None) or "application/octet-stream"
            payload = att.data
            if isinstance(payload, bytes):
                parsed.attachments.append(ParsedAttachment(name, mimetype, payload))
            elif payload is not None:
                # Embedded MSG: export the inner message to bytes when possible.
                try:
                    buf = io.BytesIO()
                    payload.export(buf)
                    parsed.attachments.append(ParsedAttachment(name or "embedded.msg", "application/vnd.ms-outlook",
                                                               buf.getvalue()))
                except Exception:
                    parsed.attachments.append(ParsedAttachment(name or "embedded.msg", "application/vnd.ms-outlook", b""))
        return parsed
    finally:
        msg.close()
