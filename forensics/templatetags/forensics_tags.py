import re

from django import template

register = template.Library()


@register.filter
def defang(value):
    """hxxps://evil[.]com – make indicators non-clickable in reports."""
    text = str(value or "")
    text = re.sub(r"(?i)\bhttp", "hxxp", text)
    return re.sub(r"\.(?=[a-z0-9\-]+(?:[/:?#]|$))", "[.]", text, count=0)


@register.filter
def get(mapping, key):
    return (mapping or {}).get(key)
