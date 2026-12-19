"""Unit tests for InvestiTrace parsing, EXIF extraction, hashing, and correlation."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import load_sample_case
from engine import (
    AIConfig,
    Claim,
    ai_extract_unstructured_evidence,
    ai_parse_claim,
    answer_question,
    assess_claim,
    compute_sha256,
    generate_case_brief,
    parse_claim_text,
    parse_evidence_bytes,
    verify_citations,
    verify_integrity,
)
from engine.normalizer import haversine_km, parse_timestamp
from engine.parsers import extract_jpeg_exif


class TestHashing(unittest.TestCase):
    def test_sha256_roundtrip(self) -> None:
        raw = b"evidence payload"
        digest = compute_sha256(raw)
        self.assertEqual(len(digest), 64)
        self.assertTrue(verify_integrity(raw, digest))
        self.assertFalse(verify_integrity(b"tampered", digest))


class TestNormalizer(unittest.TestCase):
    def test_utc_to_ist_conversion(self) -> None:
        dt, note = parse_timestamp("2026-11-14T04:22:19Z", target_tz_offset="+05:30")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.hour, 9)
        self.assertEqual(dt.minute, 52)
        self.assertIn("->", note)

    def test_exif_format(self) -> None:
        dt, _ = parse_timestamp("2026:11:14 10:04:15", target_tz_offset="+05:30")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.strftime("%Y-%m-%d %H:%M:%S"), "2026-11-14 10:04:15")

    def test_syslog_format(self) -> None:
        dt, note = parse_timestamp("Nov 14 09:24:12", target_tz_offset="+05:30", default_year=2026)
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)
        self.assertIn("syslog", note)

    def test_haversine_distance(self) -> None:
        dist = haversine_km(12.9352, 77.6245, 12.9784, 77.6408)
        self.assertGreater(dist, 4.5)
        self.assertLess(dist, 6.0)


class TestParsersAndExif(unittest.TestCase):
    def test_real_jpeg_exif_harbor(self) -> None:
        jpg = (ROOT / "sample_cases" / "harbor_office_case" / "street_photo.jpg").read_bytes()
        exif = extract_jpeg_exif(jpg)
        self.assertEqual(exif.get("camera_make"), "Google")
        self.assertEqual(exif.get("camera_model"), "Pixel 8")
        self.assertEqual(exif.get("datetime_original"), "2026:11:14 10:04:15")
        self.assertAlmostEqual(exif.get("latitude", 0.0), 12.9784, places=3)
        self.assertAlmostEqual(exif.get("longitude", 0.0), 77.6408, places=3)

        src_type, parser, events, _, warnings, _ = parse_evidence_bytes(
            "EV-T1", "street_photo.jpg", jpg, target_tz_offset="+05:30"
        )
        self.assertEqual(src_type, "photo")
        self.assertEqual(parser, "jpeg_exif_parser")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].location, "North Tower Office Lobby Entrance")
        self.assertFalse(warnings)

    def test_receipt_text_parser(self) -> None:
        raw = (ROOT / "sample_cases" / "harbor_office_case" / "coffee_receipt.txt").read_bytes()
        src_type, parser, events, _, _, _ = parse_evidence_bytes("EV-T2", "coffee_receipt.txt", raw)
        self.assertEqual(src_type, "receipt")
        self.assertEqual(parser, "receipt_text_parser")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].amount, "$6.85")
        self.assertIn("Harbor Coffee Shop", events[0].location)

    def test_wifi_utc_log_parser(self) -> None:
        raw = (ROOT / "sample_cases" / "harbor_office_case" / "wifi_access.log").read_bytes()
        src_type, _, events, _, _, _ = parse_evidence_bytes("EV-T3", "wifi_access.log", raw, target_tz_offset="+05:30")
        self.assertEqual(src_type, "wifi")
        self.assertEqual(len(events), 5)
        # 04:22:19Z -> 09:52:19 IST
        hq_event = [e for e in events if "HQ-Corp-5G" in e.summary][0]
        self.assertIn("09:52:19", hq_event.timestamp_iso)


class TestClaimCorrelation(unittest.TestCase):
    def test_parse_claim_text(self) -> None:
        parsed = parse_claim_text(
            "I was at Harbor Coffee Shop from 09:00 to 10:30 on 2026-11-14 and never connected to the office Wi-Fi."
        )
        self.assertEqual(parsed["date"], "2026-11-14")
        self.assertEqual(parsed["start_time"], "09:00")
        self.assertEqual(parsed["end_time"], "10:30")
        self.assertEqual(parsed["location"], "Harbor Coffee Shop")
        self.assertTrue(any("office wi-fi" in t for t in parsed["negated_terms"]))

    def test_harbor_office_case_contradicted(self) -> None:
        state = load_sample_case("harbor_office_case")
        snap = state.snapshot()
        assessment = snap["assessment"]
        self.assertEqual(assessment["verdict"], "CONTRADICTED")
        self.assertGreater(assessment["contradiction_weight"], 0)
        cats = {f["category"] for f in assessment["findings"]}
        self.assertIn("negation_violation", cats)
        self.assertIn("contradiction", cats)
        self.assertIn("clock_note", cats)
        self.assertTrue(all(ev["integrity_ok"] for ev in snap["evidence"]))

    def test_library_alibi_case_corroborated(self) -> None:
        state = load_sample_case("library_alibi_case")
        snap = state.snapshot()
        assessment = snap["assessment"]
        self.assertEqual(assessment["verdict"], "CORROBORATED")
        self.assertEqual(assessment["contradiction_weight"], 0)
        self.assertGreaterEqual(assessment["stats"]["unique_corroborating_sources"], 3)
        cats = {f["category"] for f in assessment["findings"]}
        self.assertIn("convergence", cats)

    def test_empty_evidence_insufficient(self) -> None:
        result = assess_claim([], Claim(statement="At park", date="2026-11-14", start_time="10:00", end_time="11:00", location="Park"))
        self.assertEqual(result.verdict, "INSUFFICIENT_EVIDENCE")


class TestAIAssistant(unittest.TestCase):
    def test_local_case_brief_citations_verified(self) -> None:
        snap = load_sample_case("harbor_office_case").snapshot()
        cfg = AIConfig(provider="local")
        res = generate_case_brief(snap, cfg)
        self.assertEqual(res["mode"], "local")
        self.assertTrue(res["citations"]["all_verified"])
        self.assertGreater(len(res["citations"]["cited_evidence_ids"]), 0)
        self.assertTrue(res["brief"]["key_contradictions"])
        self.assertTrue(res["brief"]["alternative_hypotheses"])
        self.assertTrue(res["brief"]["recommended_next_steps"])

    def test_local_qa_time_window_and_contradictions(self) -> None:
        snap = load_sample_case("harbor_office_case").snapshot()
        cfg = AIConfig(provider="local")
        r_win = answer_question("What happened between 09:45 and 10:15?", snap, [], cfg)
        self.assertIn("09:52", r_win["answer"])
        self.assertTrue(r_win["citations"]["all_verified"])
        r_con = answer_question("What contradicts the claim?", snap, [], cfg)
        self.assertIn("EV-002", r_con["answer"])
        self.assertIn("EV-004", r_con["answer"])

    def test_citation_audit_catches_fake_id(self) -> None:
        snap = load_sample_case("harbor_office_case").snapshot()
        audit = verify_citations("See [EV-002] and fabricated [EV-999].", snap)
        self.assertFalse(audit["all_verified"])
        self.assertEqual(audit["unknown_evidence_ids"], ["EV-999"])
        self.assertIn("EV-002", audit["cited_evidence_ids"])

    def test_ai_extract_unstructured_evidence_local(self) -> None:
        cfg = AIConfig(provider="local")
        messy = "At 09:48 am Jordan walked into North Tower lobby. Around 10:02 am Maya texted him about the drive."
        res = ai_extract_unstructured_evidence(messy, default_date="2026-11-14", timezone_offset="+05:30", config=cfg)
        self.assertEqual(len(res["events"]), 2)
        self.assertIn("09:48", res["events"][0]["timestamp"])
        self.assertEqual(res["events"][1]["source_type"], "message")

    def test_ai_parse_claim_local_fallback(self) -> None:
        cfg = AIConfig(provider="local")
        res = ai_parse_claim(
            "I was at Central Library from 14:00 to 16:00 on 2026-11-18 and did not visit South Warehouse.",
            "+05:30",
            cfg,
        )
        self.assertEqual(res["parsed"]["location"], "Central Library")
        self.assertEqual(res["parsed"]["start_time"], "14:00")


if __name__ == "__main__":
    unittest.main(verbosity=2)
