"""InvestiTrace — Zero-dependency digital-forensics evidence-correlation prototype.

Run:
    python app.py
Then open http://127.0.0.1:8080 in your browser.
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import mimetypes
import re
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from engine import (
    AIConfig,
    Claim,
    EvidenceFile,
    TimelineEvent,
    ai_extract_unstructured_evidence,
    ai_parse_claim,
    answer_question,
    assess_claim,
    compute_sha256,
    generate_case_brief,
    parse_claim_text,
    parse_evidence_bytes,
)

ROOT_DIR = Path(__file__).resolve().parent
STATIC_DIR = ROOT_DIR / "static"
SAMPLE_CASES_DIR = ROOT_DIR / "sample_cases"


class CaseState:
    """Holds all ingested evidence, raw bytes (for integrity checks), events, and claim."""

    def __init__(
        self,
        case_id: str,
        title: str,
        description: str = "",
        investigator: str = "Investigator",
        claim: Optional[Claim] = None,
    ) -> None:
        self.case_id = case_id
        self.title = title
        self.description = description
        self.investigator = investigator
        self.claim = claim or Claim(statement="")
        self.evidence: List[EvidenceFile] = []
        self.raw_store: Dict[str, bytes] = {}
        self.events: List[TimelineEvent] = []
        self._ev_counter = 0

    def next_evidence_id(self) -> str:
        self._ev_counter += 1
        return f"EV-{self._ev_counter:03d}"

    def add_evidence_bytes(
        self,
        filename: str,
        raw_bytes: bytes,
        source_type: Optional[str] = None,
    ) -> EvidenceFile:
        ev_id = self.next_evidence_id()
        sha = compute_sha256(raw_bytes)
        default_year = None
        if self.claim.date and re.match(r"^\d{4}-", self.claim.date):
            default_year = int(self.claim.date[:4])

        detected_type, parser_used, extracted_events, raw_preview, warnings, metadata = parse_evidence_bytes(
            evidence_id=ev_id,
            filename=filename,
            raw_bytes=raw_bytes,
            source_type=source_type or None,
            target_tz_offset=self.claim.timezone_offset or "+05:30",
            default_year=default_year,
        )
        record = EvidenceFile(
            evidence_id=ev_id,
            filename=filename,
            source_type=detected_type,
            sha256=sha,
            size_bytes=len(raw_bytes),
            ingested_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            raw_preview=raw_preview,
            event_count=len(extracted_events),
            parser_used=parser_used,
            warnings=warnings,
            metadata=metadata,
        )
        self.evidence.append(record)
        self.raw_store[ev_id] = raw_bytes
        self.events.extend(extracted_events)
        return record

    def reparse_all(self) -> None:
        """Re-parse all stored raw bytes (e.g., after timezone offset or source-type change)."""
        old_evidence = list(self.evidence)
        self.events = []
        default_year = None
        if self.claim.date and re.match(r"^\d{4}-", self.claim.date):
            default_year = int(self.claim.date[:4])

        for rec in old_evidence:
            raw_bytes = self.raw_store.get(rec.evidence_id, b"")
            detected_type, parser_used, extracted_events, raw_preview, warnings, metadata = parse_evidence_bytes(
                evidence_id=rec.evidence_id,
                filename=rec.filename,
                raw_bytes=raw_bytes,
                source_type=rec.source_type,
                target_tz_offset=self.claim.timezone_offset or "+05:30",
                default_year=default_year,
            )
            rec.source_type = detected_type
            rec.parser_used = parser_used
            rec.event_count = len(extracted_events)
            rec.raw_preview = raw_preview
            rec.warnings = warnings
            rec.metadata = metadata
            self.events.extend(extracted_events)

    def remove_evidence(self, evidence_id: str) -> bool:
        before = len(self.evidence)
        self.evidence = [e for e in self.evidence if e.evidence_id != evidence_id]
        if len(self.evidence) == before:
            return False
        self.raw_store.pop(evidence_id, None)
        self.events = [ev for ev in self.events if ev.evidence_id != evidence_id]
        return True

    def verify_all_hashes(self) -> Dict[str, bool]:
        return {
            rec.evidence_id: (compute_sha256(self.raw_store.get(rec.evidence_id, b"")) == rec.sha256)
            for rec in self.evidence
        }

    def snapshot(self) -> Dict[str, Any]:
        assessment = assess_claim(self.events, self.claim)
        ordered_events = sorted(self.events, key=lambda e: (e.timestamp_epoch, e.evidence_id, e.event_id))
        integrity = self.verify_all_hashes()
        ev_list = []
        for rec in self.evidence:
            d = rec.to_dict()
            d["integrity_ok"] = integrity.get(rec.evidence_id, False)
            ev_events = [e for e in ordered_events if e.evidence_id == rec.evidence_id]
            d["first_timestamp"] = ev_events[0].timestamp_iso if ev_events else ""
            d["last_timestamp"] = ev_events[-1].timestamp_iso if ev_events else ""
            ev_list.append(d)

        return {
            "case": {
                "case_id": self.case_id,
                "title": self.title,
                "description": self.description,
                "investigator": self.investigator,
            },
            "claim": self.claim.to_dict(),
            "evidence": ev_list,
            "timeline": [e.to_dict() for e in ordered_events],
            "assessment": assessment.to_dict(),
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    def timeline_csv(self) -> str:
        snap = self.snapshot()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Event ID", "Evidence ID", "Source File", "Source Type",
            "Normalized Timestamp", "Raw Timestamp", "Timezone Note",
            "Correlation Status", "Correlation Reason", "Location",
            "Latitude", "Longitude", "Actor", "Device", "Summary",
        ])
        for ev in snap["timeline"]:
            writer.writerow([
                ev["event_id"], ev["evidence_id"], ev["source_file"], ev["source_type"],
                ev["timestamp_iso"], ev["raw_timestamp"], ev["timezone_note"],
                ev["correlation_status"], ev["correlation_reason"], ev["location"],
                ev["latitude"] if ev["latitude"] is not None else "",
                ev["longitude"] if ev["longitude"] is not None else "",
                ev["actor"], ev["device"], ev["summary"],
            ])
        return buf.getvalue()


def list_sample_cases() -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    if not SAMPLE_CASES_DIR.exists():
        return items
    for sub in sorted(SAMPLE_CASES_DIR.iterdir()):
        info_file = sub / "case_info.json"
        if sub.is_dir() and info_file.exists():
            try:
                info = json.loads(info_file.read_text(encoding="utf-8"))
                items.append({
                    "slug": sub.name,
                    "case_id": info.get("case_id", sub.name),
                    "title": info.get("title", sub.name),
                    "description": info.get("description", ""),
                })
            except (json.JSONDecodeError, OSError):
                continue
    return items


def load_sample_case(slug: str) -> CaseState:
    case_dir = SAMPLE_CASES_DIR / slug
    info_file = case_dir / "case_info.json"
    if not info_file.exists():
        raise FileNotFoundError(f"Sample case '{slug}' not found.")
    info = json.loads(info_file.read_text(encoding="utf-8"))
    claim = Claim.from_dict(info.get("claim", {}))
    state = CaseState(
        case_id=info.get("case_id", slug.upper()),
        title=info.get("title", slug),
        description=info.get("description", ""),
        investigator=info.get("investigator", "Investigator"),
        claim=claim,
    )
    for spec in info.get("evidence_files", []):
        fp = case_dir / spec["filename"]
        if fp.exists():
            state.add_evidence_bytes(fp.name, fp.read_bytes(), source_type=spec.get("source_type"))
    return state


def make_blank_case() -> CaseState:
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return CaseState(
        case_id=f"NEW-{stamp}",
        title="New Investigation Case",
        description="Upload message records, Wi-Fi logs, receipts, or photo files to begin evidence correlation.",
        investigator="Investigator",
        claim=Claim(
            statement="",
            date=datetime.now().strftime("%Y-%m-%d"),
            start_time="09:00",
            end_time="11:00",
            timezone_offset="+05:30",
        ),
    )


# Active workstation state (default: Harbor Coffee vs. HQ Office sample case)
def _init_default_state() -> CaseState:
    samples = list_sample_cases()
    for s in samples:
        if s["slug"] == "harbor_office_case":
            return load_sample_case("harbor_office_case")
    if samples:
        return load_sample_case(samples[0]["slug"])
    return make_blank_case()


STATE: CaseState = _init_default_state()
AI_CONFIG: AIConfig = AIConfig()


class InvestiTraceHandler(BaseHTTPRequestHandler):
    server_version = "InvestiTrace/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Concise server logs
        print(f"[InvestiTrace] {self.address_string()} - {format % args}")

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str, download_name: str = "") -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_static(self, rel_path: str) -> None:
        safe = rel_path.lstrip("/") or "index.html"
        target = (STATIC_DIR / safe).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        mime, _ = mimetypes.guess_type(target.name)
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith(("text/", "application/javascript")) else (mime or "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/state":
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            snap["ai_status"] = AI_CONFIG.public_status()
            self._send_json(snap)
            return

        if path == "/api/ai/status":
            self._send_json(AI_CONFIG.public_status())
            return

        if path == "/api/samples":
            self._send_json({"sample_cases": list_sample_cases()})
            return

        if path == "/api/export/json":
            data = json.dumps(STATE.snapshot(), indent=2, ensure_ascii=False)
            self._send_text(data, "application/json; charset=utf-8", f"{STATE.case_id}_report.json")
            return

        if path == "/api/export/csv":
            self._send_text(STATE.timeline_csv(), "text/csv; charset=utf-8", f"{STATE.case_id}_timeline.csv")
            return

        if path == "/api/verify":
            self._send_json({"integrity": STATE.verify_all_hashes()})
            return

        if path.startswith("/api/"):
            self._send_json({"error": "Unknown API endpoint"}, status=HTTPStatus.NOT_FOUND)
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        global STATE
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except json.JSONDecodeError as exc:
            self._send_json({"error": f"Invalid JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/case/load-sample":
            slug = str(body.get("slug", "")).strip()
            try:
                STATE = load_sample_case(slug)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                return
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        if path == "/api/case/new":
            STATE = make_blank_case()
            if body.get("title"):
                STATE.title = str(body["title"]).strip()
            if body.get("case_id"):
                STATE.case_id = str(body["case_id"]).strip()
            if body.get("investigator"):
                STATE.investigator = str(body["investigator"]).strip()
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        if path == "/api/case/meta":
            for attr in ("case_id", "title", "description", "investigator"):
                if attr in body:
                    setattr(STATE, attr, str(body[attr]).strip())
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        if path == "/api/claim":
            prev_tz = STATE.claim.timezone_offset
            STATE.claim = Claim.from_dict(body)
            if STATE.claim.timezone_offset != prev_tz:
                STATE.reparse_all()
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        if path == "/api/claim/parse":
            statement = str(body.get("statement", ""))
            tz = str(body.get("timezone_offset", STATE.claim.timezone_offset or "+05:30"))
            result = ai_parse_claim(statement, timezone_offset=tz, config=AI_CONFIG)
            self._send_json(result)
            return

        if path == "/api/ai/config":
            if "provider" in body:
                AI_CONFIG.provider = str(body["provider"]).strip().lower() or "auto"
            if "api_key" in body and body["api_key"] != "__KEEP__":
                AI_CONFIG.api_key = str(body["api_key"]).strip()
            if "model" in body:
                AI_CONFIG.model = str(body["model"]).strip()
            if "base_url" in body:
                AI_CONFIG.base_url = str(body["base_url"]).strip()
            self._send_json(AI_CONFIG.public_status())
            return

        if path == "/api/ai/brief":
            snap = STATE.snapshot()
            result = generate_case_brief(snap, config=AI_CONFIG)
            self._send_json(result)
            return

        if path == "/api/ai/ask":
            question = str(body.get("question", "")).strip()
            history = body.get("history") or []
            if not question:
                self._send_json({"error": "Question cannot be empty."}, status=HTTPStatus.BAD_REQUEST)
                return
            snap = STATE.snapshot()
            result = answer_question(question, snap, history, config=AI_CONFIG)
            self._send_json(result)
            return

        if path == "/api/ai/extract-evidence":
            raw_text = str(body.get("raw_text", "")).strip()
            filename = str(body.get("filename", "ai_extracted_notes.txt")).strip() or "ai_extracted_notes.txt"
            if not raw_text:
                self._send_json({"error": "No raw text provided."}, status=HTTPStatus.BAD_REQUEST)
                return
            default_date = STATE.claim.date or datetime.now().strftime("%Y-%m-%d")
            tz = STATE.claim.timezone_offset or "+05:30"
            ext = ai_extract_unstructured_evidence(raw_text, default_date=default_date, timezone_offset=tz, config=AI_CONFIG)
            extracted_events = ext.get("events") or []
            if not extracted_events:
                self._send_json({
                    "error": "No timestamped events could be extracted from that text. Include at least a time (e.g. 09:45).",
                    "mode": ext.get("mode", "local"),
                    "fallback_note": ext.get("fallback_note", ""),
                }, status=HTTPStatus.BAD_REQUEST)
                return
            # Store provenance-tagged JSON artifact so the raw text and AI mode are auditable
            json_name = re.sub(r"\.[^.]+$", "", filename) + ".ai.json"
            payload = {
                "ai_extracted_from": filename,
                "ai_mode": ext.get("mode", "local"),
                "original_text": raw_text,
                "events": extracted_events,
            }
            raw_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
            # Determine dominant source type
            types = [str(e.get("source_type", "log")) for e in extracted_events]
            dominant = max(set(types), key=types.count) if types else "log"
            rec = STATE.add_evidence_bytes(filename=json_name, raw_bytes=raw_bytes, source_type=dominant)
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            snap["ai_status"] = AI_CONFIG.public_status()
            snap["ai_extraction"] = {
                "mode": ext.get("mode", "local"),
                "is_live_llm": ext.get("is_live_llm", False),
                "fallback_note": ext.get("fallback_note", ""),
                "evidence_id": rec.evidence_id,
                "event_count": len(extracted_events),
            }
            self._send_json(snap)
            return

        if path == "/api/evidence/upload":
            files = body.get("files") or []
            if not files:
                self._send_json({"error": "No files supplied."}, status=HTTPStatus.BAD_REQUEST)
                return
            added = []
            for f in files:
                filename = str(f.get("filename", "evidence.txt")).strip() or "evidence.txt"
                source_type = str(f.get("source_type", "")).strip() or None
                if "content_base64" in f and f["content_base64"]:
                    b64 = str(f["content_base64"])
                    if "," in b64 and b64.startswith("data:"):
                        b64 = b64.split(",", 1)[1]
                    raw_bytes = base64.b64decode(b64)
                else:
                    raw_bytes = str(f.get("content_text", "")).encode("utf-8")
                rec = STATE.add_evidence_bytes(filename=filename, raw_bytes=raw_bytes, source_type=source_type)
                added.append(rec.to_dict())
            snap = STATE.snapshot()
            snap["added"] = added
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        if path == "/api/evidence/retype":
            ev_id = str(body.get("evidence_id", "")).strip()
            new_type = str(body.get("source_type", "")).strip()
            found = False
            for rec in STATE.evidence:
                if rec.evidence_id == ev_id:
                    rec.source_type = new_type
                    found = True
                    break
            if not found:
                self._send_json({"error": f"Evidence {ev_id} not found."}, status=HTTPStatus.NOT_FOUND)
                return
            STATE.reparse_all()
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return

        self._send_json({"error": "Unknown API endpoint"}, status=HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/evidence/"):
            ev_id = parsed.path.split("/api/evidence/", 1)[1].strip()
            if not STATE.remove_evidence(ev_id):
                self._send_json({"error": f"Evidence {ev_id} not found."}, status=HTTPStatus.NOT_FOUND)
                return
            snap = STATE.snapshot()
            snap["sample_cases"] = list_sample_cases()
            self._send_json(snap)
            return
        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the InvestiTrace evidence-correlation prototype.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), InvestiTraceHandler)
    print(f"InvestiTrace running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down InvestiTrace...")
        server.server_close()


if __name__ == "__main__":
    main()
