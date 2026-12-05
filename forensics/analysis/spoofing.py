"""Sender-identity spoofing indicators (display-name abuse, lookalikes, mismatched identities)."""
import re
import unicodedata

from ..parsers.base import ParsedEmail
from .common import FindingData
from .domains import (BRANDS, FREE_MAIL, LEGIT_BRAND_DOMAINS, domain_of_address, domains_aligned, levenshtein,
                      lookalike_brand, registered_domain, split_domain)

EMAIL_IN_TEXT = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
URGENCY = re.compile(
    r"\b(urgent|immediately|within 24 hours|account (?:will be )?(?:suspended|locked|closed|disabled)|"
    r"verify your (?:account|identity)|unusual (?:sign-in|activity)|confirm your (?:password|details)|"
    r"password (?:expires|expired)|final notice|action required|invoice overdue|wire transfer|gift cards?|"
    r"payment (?:failed|declined)|mailbox (?:is )?full)\b", re.I)

# Letters from other scripts that render like Latin ones (Greek / Cyrillic / fullwidth are the usual
# picks in lures): "LΕDGΕR" with Greek Epsilons reads as LEDGER but defeats naive brand matching.
CONFUSABLES = str.maketrans({
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ν": "v", "α": "a", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "ɑ": "a", "ı": "i",
})


def fold_confusables(text):
    """Latin look-alike version of text (also folds fullwidth/compatibility forms via NFKC)."""
    return unicodedata.normalize("NFKC", text or "").translate(CONFUSABLES)


def _scripts(text):
    out = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "?")
    return out


def mixed_script_letters(text):
    """Non-Latin letters hidden among Latin ones, e.g. ['Ε (GREEK CAPITAL LETTER EPSILON)']."""
    if "LATIN" not in _scripts(text):
        return []
    found = []
    for word in re.findall(r"\w+", text):
        if len(_scripts(word)) > 1:
            found += [f"{ch} ({unicodedata.name(ch, '?')})" for ch in word
                      if ch.isalpha() and not unicodedata.name(ch, "").startswith("LATIN") and ch.translate(CONFUSABLES) != ch]
    return sorted(set(found))


def analyze_spoofing(parsed: ParsedEmail, auth_summary: dict):
    findings = []
    display, from_addr = parsed.from_parsed
    from_domain = domain_of_address(from_addr)
    from_org = registered_domain(from_domain) if from_domain else ""

    # 1. Display name carrying a different email address: "support@paypal.com" <x@evil.ru>
    for embedded in EMAIL_IN_TEXT.findall(display):
        if domain_of_address(embedded.lower()) and not domains_aligned(domain_of_address(embedded.lower()), from_domain):
            findings.append(FindingData(
                "spoofing", "high", "Display name contains a different email address",
                f"The display name shows '{embedded}' but the actual sender is '{from_addr}'. Many mail clients "
                "show only the display name.", {"display_name": display, "from": from_addr}, 30))
            break

    # 1b. Look-alike letters from another script hidden in the display name or subject
    for label, text in (("display name", display), ("subject", parsed.subject)):
        odd = mixed_script_letters(text)
        if odd:
            findings.append(FindingData(
                "spoofing", "high", f"Look-alike characters in the {label}",
                f"'{text}' mixes Latin with letters from another script that look the same "
                f"(reads as '{fold_confusables(text)}'). This is used to slip brand names past filters.",
                {label.replace(" ", "_"): text, "reads_as": fold_confusables(text), "characters": odd[:10]},
                30 if label == "display name" else 20))

    # 2. Brand in display name, sent from an unrelated domain (after folding look-alike letters)
    display_compact = re.sub(r"[^a-z0-9]", "", fold_confusables(display).lower())
    for brand, domains in BRANDS.items():
        if len(brand) >= 4 and brand in display_compact and from_org not in domains:
            sev, score = ("high", 25) if from_org in FREE_MAIL else ("medium", 15)
            findings.append(FindingData(
                "spoofing", sev, f"Display name impersonates '{brand}'",
                f"Display name '{display}' references {brand}, but the message comes from '{from_domain}'"
                + (" (a free webmail provider)." if from_org in FREE_MAIL else "."),
                {"display_name": display, "from_domain": from_domain, "expected": sorted(domains)}, score))
            break

    # 3. Lookalike sender domain
    if from_domain:
        brand = lookalike_brand(from_domain)
        if brand:
            findings.append(FindingData("spoofing", "high", f"Sender domain imitates '{brand[0]}'",
                                        f"'{from_domain}': {brand[1]}.", {"from_domain": from_domain}, 35))

    # 4. Cousin domain of the recipient's own organisation (BEC pattern)
    recipient_orgs = {registered_domain(domain_of_address(a)) for a in parsed.addresses("To") + parsed.addresses("Cc")}
    for org in recipient_orgs - {from_org, ""}:
        org_label, from_label = split_domain(org)[1], split_domain(from_org)[1] if from_org else ""
        if from_label and org_label and len(org_label) >= 4 and 0 < levenshtein(org_label, from_label) <= 2:
            findings.append(FindingData(
                "spoofing", "high", "Sender domain is a lookalike of the recipient's domain",
                f"'{from_org}' closely resembles the recipient organisation '{org}' – a classic business email "
                "compromise (BEC) technique.", {"from": from_org, "recipient": org}, 35))

    # 5. Reply-To redirection
    reply_to = parsed.reply_to
    if reply_to and from_addr and reply_to != from_addr:
        rt_domain = domain_of_address(reply_to)
        if not domains_aligned(rt_domain, from_domain):
            free = registered_domain(rt_domain) in FREE_MAIL
            findings.append(FindingData(
                "spoofing", "high" if free else "medium", "Reply-To points to a different domain",
                f"Replies go to '{reply_to}' instead of '{from_addr}'"
                + (", a free webmail account." if free else "."),
                {"from": from_addr, "reply_to": reply_to}, 20 if free else 12))

    # 6. Sender header mismatch
    sender = parsed.get("Sender")
    if sender:
        sender_domain = domain_of_address(re.sub(r".*<|>.*", "", sender).strip().lower())
        if sender_domain and not domains_aligned(sender_domain, from_domain):
            findings.append(FindingData("spoofing", "low", "Sender header differs from From",
                                        "Legitimate for mailing lists and delegates; also used to disguise origin.",
                                        {"sender": sender, "from": from_addr}, 5))

    # 7. Envelope / header identity misalignment (only meaningful if DMARC didn't already flag it)
    dmarc_result = auth_summary.get("dmarc", {}).get("result", "none")
    if dmarc_result in ("none", "") and from_domain and not auth_summary.get("dmarc_alignment_pass"):
        spf_dom = auth_summary.get("spf", {}).get("mailfrom_domain", "")
        dkim_doms = [r.get("domain") for r in auth_summary.get("dkim", {}).get("results", []) if r.get("domain")]
        if spf_dom or dkim_doms:
            findings.append(FindingData(
                "spoofing", "medium", "From domain is not aligned with authenticated domains",
                f"Neither the envelope sender ('{spf_dom or '-'}') nor DKIM signing domains ({', '.join(dkim_doms) or '-'}) "
                f"match '{from_domain}'. This would fail DMARC.",
                {"from_domain": from_domain, "spf_domain": spf_dom, "dkim_domains": dkim_doms}, 15))

    # 8. Brand domain in From but authentication failed outright
    if from_org in LEGIT_BRAND_DOMAINS and auth_summary.get("spf", {}).get("result") in ("fail", "softfail") \
            and not auth_summary.get("dkim", {}).get("aligned"):
        findings.append(FindingData("spoofing", "critical", f"Spoofed {from_org} sender",
                                    "From claims a major brand domain but SPF failed and no aligned DKIM signature "
                                    "passed.", {"from_domain": from_domain}, 40))

    # 9. Social-engineering language (weak signal, capped)
    body = f"{parsed.subject}\n{parsed.body_text}\n{re.sub(r'<[^>]+>', ' ', parsed.body_html)}"
    phrases = sorted({m.group(0).lower() for m in URGENCY.finditer(body)})
    if phrases:
        findings.append(FindingData("content", "low" if len(phrases) < 3 else "medium",
                                    "Urgency / credential-lure language",
                                    "Pressure tactics typical of phishing lures.", {"phrases": phrases[:10]},
                                    min(4 * len(phrases), 15)))
    return findings
