"""Malformed and obfuscated headers seen in real phishing (phishing_pot-style samples)."""
from django.test import SimpleTestCase

from forensics.analysis.spoofing import analyze_spoofing, fold_confusables, mixed_script_letters
from forensics.parsers.eml import parse_eml


class HostileHeaderTests(SimpleTestCase):
    def test_unquoted_specials_in_display_name_still_give_the_sender(self):
        p = parse_eml("From: [ LΕDGΕR ] <Support@Rule.se>\nReply-To: [ X ] <a@b.example>\n\nx".encode())
        self.assertEqual(p.from_parsed, ("[ LΕDGΕR ]", "support@rule.se"))
        self.assertEqual(p.reply_to, "a@b.example")

    def test_raw_utf8_and_latin1_subjects_are_recovered(self):
        self.assertEqual(parse_eml("Subject: Seu cartão\n\nx".encode()).subject, "Seu cartão")
        self.assertEqual(parse_eml("Subject: Seu cartão\n\nx".encode("latin-1")).subject, "Seu cartão")
        self.assertEqual(parse_eml(b"Subject: =?utf-8?q?caf=C3=A9?= ok\n\nx").subject, "café ok")

    def test_greek_lookalikes_are_flagged_and_folded_for_brand_matching(self):
        self.assertEqual(fold_confusables("LΕDGΕR"), "LEDGER")
        self.assertTrue(mixed_script_letters("LΕDGΕR"))
        self.assertEqual(mixed_script_letters("Αθήνα"), [])  # all-Greek text is fine
        self.assertEqual(mixed_script_letters("Plain Latin"), [])
        p = parse_eml("From: [ LΕDGΕR ] <support@rule.se>\nTo: x@y.example\nSubject: hi\n\nx".encode())
        titles = [f.title for f in analyze_spoofing(p, {})]
        self.assertIn("Look-alike characters in the display name", titles)
        self.assertIn("Display name impersonates 'ledger'", titles)
