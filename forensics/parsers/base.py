"""Format-independent representation of a parsed email."""
from dataclasses import dataclass, field
from datetime import datetime
import re
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

_ANGLE_ADDR = re.compile(r"<\s*([^<>\s@]+@[^<>\s]+?)\s*>")
_BARE_ADDR = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")


def parse_address(value):
    """(display_name, address) from one address header, tolerating the malformed values phishing uses.

    parseaddr() gives up on unquoted specials such as '[ LEDGER ] <x@y>' and returns nothing, which
    would hide the sender from every check. Fall back to the last <addr>, then to a bare address.
    """
    value = value or ""
    name, addr = parseaddr(value)
    if addr and "@" in addr:
        return name.strip(), addr.strip().lower()
    angle = _ANGLE_ADDR.findall(value)
    if angle:
        display = value[: value.rfind("<")].strip().strip('"').strip()
        return display, angle[-1].strip().lower()
    bare = _BARE_ADDR.search(value)
    if bare:
        return value.replace(bare.group(0), "").strip(' "<>'), bare.group(0).lower()
    return name.strip(), addr.strip().lower()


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
        return parse_address(self.get("From"))

    @property
    def reply_to(self):
        return parse_address(self.get("Reply-To"))[1]

    @property
    def return_path(self):
        return parse_address(self.get("Return-Path"))[1]

    @property
    def message_id(self):
        return self.get("Message-ID").strip()

    def addresses(self, name):
        values = self.get_all(name)
        found = [addr.lower() for _, addr in getaddresses(values) if addr and "@" in addr]
        if not found:  # malformed header: salvage what looks like addresses
            found = [a.lower() for v in values for a in _BARE_ADDR.findall(v)]
        return found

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


__all__ = ["parse_address", "ParsedAttachment", "ParsedEmail", "EmailParseError", "parse_date", "unfold", "datetime"]
