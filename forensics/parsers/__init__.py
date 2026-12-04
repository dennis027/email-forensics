from .base import EmailParseError, ParsedAttachment, ParsedEmail
from .eml import parse_eml
from .msg import OLE_MAGIC, parse_msg


def detect_type(filename: str, data: bytes) -> str:
    """Return 'msg' or 'eml'. Content wins over extension (attackers rename files)."""
    if data.startswith(OLE_MAGIC):
        return "msg"
    return "eml"


def parse_email(data: bytes, file_type: str | None = None) -> ParsedEmail:
    file_type = file_type or detect_type("", data)
    return parse_msg(data) if file_type == "msg" else parse_eml(data)


__all__ = ["EmailParseError", "ParsedAttachment", "ParsedEmail", "parse_email", "detect_type"]
