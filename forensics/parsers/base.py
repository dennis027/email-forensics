"""Format-independent representation of a parsed email."""
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import getaddresses, parseaddr, parsedate_to_datetime


@dataclass
class ParsedAttachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ParsedEmail:
    headers: list  # [(name, value)] in wire order (top = most recent hop)
    body_text: str = ""
    body_html: str = ""
    attachments: list = field(default_factory=list)
    raw_bytes: bytes = b""  # original RFC 822 bytes when available (needed for DKIM re-verification)

    # --- header helpers ---------------------------------------------------
    def get_all(self, name):
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    def get(self, name, default=""):
        values = self.get_all(name)
        return values[0] if values else default

    @property
    def subject(self):
        return self.get("Subject")

    @property
    def from_parsed(self):
        """(display_name, address) of the first From header."""
        name, addr = parseaddr(self.get("From"))
        return name.strip(), addr.strip().lower()

    @property
    def reply_to(self):
        return parseaddr(self.get("Reply-To"))[1].strip().lower()

    @property
    def return_path(self):
        return parseaddr(self.get("Return-Path"))[1].strip().lower()

    @property
    def message_id(self):
        return self.get("Message-ID").strip()

    def addresses(self, name):
        return [addr.lower() for _, addr in getaddresses(self.get_all(name)) if addr]

    @property
    def date(self):
        return parse_date(self.get("Date"))


def parse_date(value):
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        from datetime import timezone

        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class EmailParseError(Exception):
    pass


def unfold(value):
    """Collapse RFC 5322 folded whitespace into single spaces."""
    return " ".join(str(value).split())


__all__ = ["ParsedAttachment", "ParsedEmail", "EmailParseError", "parse_date", "unfold", "datetime"]
