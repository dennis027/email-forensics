"""YARA scanning. Rules are compiled once per worker and recompiled when any rule file changes."""
import logging
import threading
from pathlib import Path

from django.conf import settings

log = logging.getLogger(__name__)
_lock = threading.Lock()
_cache = {"signature": None, "rules": None, "errors": []}

SEVERITY_SCORES = {"critical": 40, "high": 30, "medium": 15, "low": 5, "info": 0}


def _rule_files():
    root = Path(settings.YARA_RULES_DIR)
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*") if p.suffix in (".yar", ".yara") and p.is_file())


def get_rules():
    import yara

    files = _rule_files()
    signature = tuple((str(p), p.stat().st_mtime_ns) for p in files)
    with _lock:
        if signature == _cache["signature"]:
            return _cache["rules"]
        compiled, errors = {}, []
        # Compile file-by-file so one broken rule file doesn't disable the rest.
        for path in files:
            try:
                yara.compile(filepath=str(path))
                compiled[path.stem] = str(path)
            except yara.Error as exc:
                errors.append(f"{path.name}: {exc}")
                log.error("YARA rule file %s failed to compile: %s", path, exc)
        _cache.update(signature=signature, errors=errors,
                      rules=yara.compile(filepaths=compiled) if compiled else None)
        return _cache["rules"]


def compile_errors():
    get_rules()
    return list(_cache["errors"])


def scan_bytes(data: bytes, timeout=60):
    rules = get_rules()
    if rules is None or not data:
        return []
    import yara

    try:
        matches = rules.match(data=data, timeout=timeout)
    except yara.TimeoutError:
        return [{"rule": "_scan_timeout", "namespace": "", "tags": [], "meta": {"severity": "low"}, "strings": []}]
    except yara.Error as exc:
        log.warning("YARA scan error: %s", exc)
        return []
    out = []
    for m in matches:
        strings = []
        for s in m.strings[:10]:
            for inst in s.instances[:3]:
                strings.append({"identifier": s.identifier, "offset": inst.offset,
                                "data": inst.matched_data[:64].hex()})
        out.append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags), "meta": dict(m.meta),
                    "strings": strings})
    return out


def match_score(match):
    return SEVERITY_SCORES.get(str(match.get("meta", {}).get("severity", "medium")).lower(), 15)


def match_severity(match):
    severity = str(match.get("meta", {}).get("severity", "medium")).lower()
    return severity if severity in SEVERITY_SCORES else "medium"
