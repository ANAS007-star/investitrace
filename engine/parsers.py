"""Multi-format digital-forensics evidence parsers (pure Python stdlib).

Supports:
- Message records: CSV, JSON, TXT chat exports (WhatsApp/SMS style)
- Wi-Fi / network logs: LOG/TXT router auth logs, CSV, JSON
- Receipts / transactions: TXT POS receipts, JSON, CSV
- Photo records: Binary JPEG EXIF (APP1 TIFF parser in pure Python), JSON metadata, TXT photo records
- Generic timestamped logs: CSV, JSON, TXT/LOG fallback
"""

from __future__ import annotations

import csv
import io
import json
import re
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .models import SOURCE_RELIABILITY_WEIGHTS, TimelineEvent
from .normalizer import normalize_location, parse_timestamp


# Timestamp patterns used in unstructured text extraction
TS_PATTERNS = [
    r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+UTC|\s+GMT)?",
    r"\d{4}:\d{2}:\d{2}\s+\d{2}:\d{2}:\d{2}",
    r"\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?",
    r"\d{1,2}-\d{1,2}-\d{4}\s+\d{2}:\d{2}(?::\d{2})?",
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?",
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",
]
COMBINED_TS_RE = re.compile("|".join(f"({p})" for p in TS_PATTERNS))


def _first_nonempty(mapping: Dict[str, Any], keys: List[str]) -> str:
    lower_map = {str(k).lower().strip(): v for k, v in mapping.items()}
    for key in keys:
        if key in lower_map and lower_map[key] not in (None, ""):
            return str(lower_map[key]).strip()
    return ""


def _parse_float(val: Any) -> Optional[float]:
    if val in (None, ""):
        return None
    try:
        return float(str(val).strip())
    except ValueError:
        return None


def _make_event(
    evidence_id: str,
    filename: str,
    source_type: str,
    event_index: int,
    raw_timestamp: str,
    summary: str,
    target_tz_offset: str,
    default_year: Optional[int],
    actor: str = "",
    location: str = "",
    latitude: Optional[float] = None,
    longitude: Optional[float] = None,
    device: str = "",
    amount: Optional[str] = None,
    raw_snippet: str = "",
    extracted_fields: Optional[Dict[str, Any]] = None,
) -> Optional[TimelineEvent]:
    dt, tz_note = parse_timestamp(raw_timestamp, target_tz_offset=target_tz_offset, default_year=default_year)
    if dt is None:
        return None
    return TimelineEvent(
        event_id=f"{evidence_id}-E{event_index:02d}",
        evidence_id=evidence_id,
        source_file=filename,
        source_type=source_type,
        timestamp_iso=dt.isoformat(),
        timestamp_epoch=dt.timestamp(),
        raw_timestamp=str(raw_timestamp).strip(),
        timezone_note=tz_note,
        summary=summary.strip(),
        actor=actor.strip(),
        location=location.strip(),
        location_normalized=normalize_location(location),
        latitude=latitude,
        longitude=longitude,
        device=device.strip(),
        amount=amount,
        raw_snippet=raw_snippet.strip()[:450],
        extracted_fields=extracted_fields or {},
        confidence_weight=SOURCE_RELIABILITY_WEIGHTS.get(source_type, 0.5),
    )


def detect_evidence_type(filename: str, raw_bytes: bytes) -> str:
    """Heuristically classify an evidence file as message, wifi, receipt, photo, or log."""
    name = filename.lower()

    # Magic bytes for JPEG / TIFF
    if raw_bytes[:3] == b"\xff\xd8\xff" or name.endswith((".jpg", ".jpeg", ".png", ".heic", ".tiff")):
        return "photo"

    if any(tok in name for tok in ("sms", "msg", "message", "chat", "whatsapp", "telegram", "imessage")):
        return "message"
    if any(tok in name for tok in ("wifi", "wi-fi", "wlan", "router", "ap_", "access_point", "dhcp", "radius")):
        return "wifi"
    if any(tok in name for tok in ("receipt", "invoice", "pos", "purchase", "transaction", "txn", "order", "payment")):
        return "receipt"
    if any(tok in name for tok in ("photo", "exif", "camera", "img", "image", "dcim", "picture")):
        return "photo"

    sample = raw_bytes[:4096].decode("utf-8", errors="ignore").lower()
    if any(tok in sample for tok in ("ssid", "bssid", "ap_location", "associated", "disassociated", "mac=", "wpa", "eapol")):
        return "wifi"
    if any(tok in sample for tok in ("subtotal", "total:", "receipt #", "card ending", "merchant", "vat", "tax:", "tender", "amount")):
        if not ("sender" in sample and "message" in sample):
            return "receipt"
    if any(tok in sample for tok in ("exif", "datetimeoriginal", "focal", "camera", "gpslatitude", "shutter")):
        return "photo"
    if any(tok in sample for tok in ("sender", "recipient", "body", "message_text", "sms", "thread")):
        return "message"
    return "log"


# ---------------------------------------------------------------------------
# Pure-Python JPEG EXIF APP1 Parser
# ---------------------------------------------------------------------------

def _rational_to_float(val: Any) -> float:
    if isinstance(val, tuple) and len(val) == 2:
        num, den = val
        return float(num) / float(den) if den else 0.0
    return float(val)


def _dms_to_decimal(dms: Any, ref: str) -> Optional[float]:
    if not isinstance(dms, (list, tuple)) or len(dms) != 3:
        return None
    deg = _rational_to_float(dms[0])
    minutes = _rational_to_float(dms[1])
    sec = _rational_to_float(dms[2])
    dec = deg + minutes / 60.0 + sec / 3600.0
    if ref and ref.upper().startswith(("S", "W")):
        dec = -dec
    return round(dec, 6)


def _read_ifd(tiff: bytes, ifd_offset: int, endian: str) -> Dict[int, Any]:
    """Read a single TIFF IFD into {tag_id: decoded_value}."""
    result: Dict[int, Any] = {}
    if ifd_offset <= 0 or ifd_offset + 2 > len(tiff):
        return result
    count = struct.unpack_from(endian + "H", tiff, ifd_offset)[0]
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
    for i in range(count):
        entry_off = ifd_offset + 2 + i * 12
        if entry_off + 12 > len(tiff):
            break
        tag, field_type, num_values = struct.unpack_from(endian + "HHI", tiff, entry_off)
        val_bytes = tiff[entry_off + 8 : entry_off + 12]
        unit_size = type_sizes.get(field_type)
        if not unit_size:
            continue
        total_bytes = unit_size * num_values
        if total_bytes <= 4:
            raw = val_bytes[:total_bytes]
        else:
            ptr = struct.unpack_from(endian + "I", val_bytes, 0)[0]
            if ptr + total_bytes > len(tiff):
                continue
            raw = tiff[ptr : ptr + total_bytes]

        try:
            if field_type == 2:  # ASCII
                result[tag] = raw.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
            elif field_type == 3:  # SHORT
                vals = struct.unpack(endian + "H" * num_values, raw)
                result[tag] = vals[0] if num_values == 1 else list(vals)
            elif field_type == 4:  # LONG
                vals = struct.unpack(endian + "I" * num_values, raw)
                result[tag] = vals[0] if num_values == 1 else list(vals)
            elif field_type == 5:  # RATIONAL
                rats = [
                    struct.unpack_from(endian + "II", raw, j * 8)
                    for j in range(num_values)
                ]
                result[tag] = rats[0] if num_values == 1 else rats
            elif field_type == 7:  # UNDEFINED
                result[tag] = raw.decode("utf-8", errors="ignore").strip("\x00 ")
        except struct.error:
            continue
    return result


def extract_jpeg_exif(data: bytes) -> Dict[str, Any]:
    """Extract key EXIF tags (Make, Model, DateTimeOriginal, GPS, UserComment) from JPEG bytes."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return {}
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9):
            pos += 2
            continue
        if marker == 0xDA:  # Start of scan
            break
        seg_len = struct.unpack_from(">H", data, pos + 2)[0]
        seg_start = pos + 4
        seg_end = seg_start + seg_len - 2
        if marker == 0xE1 and data[seg_start : seg_start + 6] == b"Exif\x00\x00":
            tiff = data[seg_start + 6 : seg_end]
            if len(tiff) < 8:
                return {}
            byte_order = tiff[:2]
            if byte_order == b"II":
                endian = "<"
            elif byte_order == b"MM":
                endian = ">"
            else:
                return {}
            ifd0_off = struct.unpack_from(endian + "I", tiff, 4)[0]
            ifd0 = _read_ifd(tiff, ifd0_off, endian)
            meta: Dict[str, Any] = {}
            if 0x010F in ifd0:
                meta["camera_make"] = ifd0[0x010F]
            if 0x0110 in ifd0:
                meta["camera_model"] = ifd0[0x0110]
            if 0x010E in ifd0:
                meta["image_description"] = ifd0[0x010E]
            if 0x0132 in ifd0:
                meta["datetime_modified"] = ifd0[0x0132]
            if 0x0131 in ifd0:
                meta["software"] = ifd0[0x0131]

            # Exif SubIFD
            if 0x8769 in ifd0 and isinstance(ifd0[0x8769], int):
                exif_ifd = _read_ifd(tiff, ifd0[0x8769], endian)
                if 0x9003 in exif_ifd:
                    meta["datetime_original"] = exif_ifd[0x9003]
                if 0x9004 in exif_ifd:
                    meta["datetime_digitized"] = exif_ifd[0x9004]
                if 0x9011 in exif_ifd:
                    meta["offset_time_original"] = exif_ifd[0x9011]
                if 0x9286 in exif_ifd:
                    comment = str(exif_ifd[0x9286])
                    for prefix in ("ASCII\x00\x00\x00", "ASCII", "UNICODE"):
                        if comment.startswith(prefix):
                            comment = comment[len(prefix):].strip()
                    if comment:
                        meta["user_comment"] = comment

            # GPS IFD
            if 0x8825 in ifd0 and isinstance(ifd0[0x8825], int):
                gps_ifd = _read_ifd(tiff, ifd0[0x8825], endian)
                lat = _dms_to_decimal(gps_ifd.get(2), str(gps_ifd.get(1, "N")))
                lon = _dms_to_decimal(gps_ifd.get(4), str(gps_ifd.get(3, "E")))
                if lat is not None and lon is not None:
                    meta["latitude"] = lat
                    meta["longitude"] = lon
            return meta
        pos = seg_end
    return {}


# ---------------------------------------------------------------------------
# Format-specific parsers
# ---------------------------------------------------------------------------

def _parse_json_records(
    text: str,
    evidence_id: str,
    filename: str,
    source_type: str,
    target_tz_offset: str,
    default_year: Optional[int],
) -> Tuple[List[TimelineEvent], List[str]]:
    events: List[TimelineEvent] = []
    warnings: List[str] = []
    data = json.loads(text)

    if isinstance(data, dict):
        # Single record or wrapper object containing a list
        list_key = next(
            (k for k in ("events", "messages", "records", "logs", "photos", "items", "entries") if isinstance(data.get(k), list)),
            None,
        )
        records = data[list_key] if list_key else [data]
    elif isinstance(data, list):
        records = data
    else:
        return [], ["JSON root is neither an object nor an array."]

    for idx, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            continue
        raw_ts = _first_nonempty(
            rec,
            [
                "timestamp", "datetime", "datetime_original", "datetimeoriginal",
                "date_time", "time", "created_at", "sent_at", "captured_at", "date",
            ],
        )
        if not raw_ts:
            warnings.append(f"Record #{idx} skipped: no timestamp field found.")
            continue

        location = _first_nonempty(rec, ["location", "place", "venue", "ap_location", "merchant", "store", "site", "address", "room"])
        device = _first_nonempty(rec, ["device", "camera", "camera_model", "model", "mac", "client_mac", "ssid", "bssid", "terminal"])
        actor = _first_nonempty(rec, ["sender", "from", "actor", "user", "author", "account", "client", "owner", "photographer"])
        lat = _parse_float(rec.get("latitude") or rec.get("lat") or (rec.get("gps") or {}).get("lat") if isinstance(rec.get("gps"), dict) else rec.get("latitude") or rec.get("lat"))
        lon = _parse_float(rec.get("longitude") or rec.get("lon") or rec.get("lng") or (rec.get("gps") or {}).get("lon") if isinstance(rec.get("gps"), dict) else rec.get("longitude") or rec.get("lon") or rec.get("lng"))
        amount = _first_nonempty(rec, ["total", "amount", "grand_total", "price"]) or None

        if source_type == "message":
            recipient = _first_nonempty(rec, ["recipient", "to", "receiver", "channel"])
            body = _first_nonempty(rec, ["body", "message", "text", "content"])
            prefix = f"{actor} -> {recipient}: " if actor and recipient else (f"{actor}: " if actor else "")
            summary = f"{prefix}{body}" if body else "Message event"
        elif source_type == "wifi":
            action = _first_nonempty(rec, ["action", "event", "status", "state"]) or "Connected"
            ssid = _first_nonempty(rec, ["ssid", "network"])
            bssid = _first_nonempty(rec, ["bssid", "ap", "ap_name"])
            parts = [f"Wi-Fi {action}"]
            if ssid:
                parts.append(f"SSID '{ssid}'")
            if location:
                parts.append(f"at {location}")
            if bssid:
                parts.append(f"({bssid})")
            summary = " ".join(parts)
        elif source_type == "receipt":
            merchant = _first_nonempty(rec, ["merchant", "store", "vendor", "location"]) or "Merchant"
            items = rec.get("items")
            item_note = ""
            if isinstance(items, list) and items:
                names = [str(i.get("name", i)) if isinstance(i, dict) else str(i) for i in items[:3]]
                item_note = f" ({', '.join(names)})"
            summary = f"Receipt at {merchant}{item_note}" + (f" — {amount}" if amount else "")
        elif source_type == "photo":
            caption = _first_nonempty(rec, ["caption", "description", "note", "user_comment", "file", "filename"])
            cam = _first_nonempty(rec, ["camera", "camera_model", "model", "device"])
            summary = f"Photo captured" + (f" — {caption}" if caption else "") + (f" [{cam}]" if cam else "")
        else:
            summary = _first_nonempty(rec, ["summary", "description", "event", "message", "action", "detail"]) or "Recorded event"

        ev = _make_event(
            evidence_id=evidence_id,
            filename=filename,
            source_type=source_type,
            event_index=len(events) + 1,
            raw_timestamp=raw_ts,
            summary=summary,
            target_tz_offset=target_tz_offset,
            default_year=default_year,
            actor=actor,
            location=location,
            latitude=lat,
            longitude=lon,
            device=device,
            amount=amount,
            raw_snippet=json.dumps(rec, ensure_ascii=False),
            extracted_fields={k: v for k, v in rec.items() if k not in ("raw",)},
        )
        if ev:
            events.append(ev)
        else:
            warnings.append(f"Record #{idx} skipped: could not parse timestamp '{raw_ts}'.")
    return events, warnings


def _parse_csv_records(
    text: str,
    evidence_id: str,
    filename: str,
    source_type: str,
    target_tz_offset: str,
    default_year: Optional[int],
) -> Tuple[List[TimelineEvent], List[str]]:
    events: List[TimelineEvent] = []
    warnings: List[str] = []
    sample = text[:2048]
    delimiter = "\t" if filename.lower().endswith(".tsv") or sample.count("\t") > sample.count(",") else ","
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")), delimiter=delimiter)
    if not reader.fieldnames:
        return [], ["CSV file has no header row."]

    for idx, row in enumerate(reader, start=1):
        if not row or all(not (v or "").strip() for v in row.values()):
            continue
        raw_ts = _first_nonempty(row, ["timestamp", "datetime", "date_time", "time", "created_at", "sent_at", "captured_at"])
        if not raw_ts:
            d = _first_nonempty(row, ["date"])
            t = _first_nonempty(row, ["time_of_day", "hour"])
            raw_ts = f"{d} {t}".strip() if d else ""
        if not raw_ts:
            warnings.append(f"Row {idx} skipped: missing timestamp column value.")
            continue

        actor = _first_nonempty(row, ["sender", "from", "user", "actor", "client", "author", "account", "direction"])
        recipient = _first_nonempty(row, ["recipient", "to", "receiver", "contact"])
        location = _first_nonempty(row, ["location", "ap_location", "venue", "place", "merchant", "store", "site", "building"])
        device = _first_nonempty(row, ["device", "mac", "client_mac", "ssid", "camera", "camera_model", "model", "terminal"])
        amount = _first_nonempty(row, ["total", "amount", "price"]) or None
        lat = _parse_float(_first_nonempty(row, ["latitude", "lat"]))
        lon = _parse_float(_first_nonempty(row, ["longitude", "lon", "lng"]))

        if source_type == "message":
            msg = _first_nonempty(row, ["message", "body", "text", "content", "snippet"])
            direction = f"{actor} -> {recipient}: " if actor and recipient else (f"{actor}: " if actor else "")
            summary = f"{direction}{msg}" if msg else "Message record"
        elif source_type == "wifi":
            action = _first_nonempty(row, ["event", "action", "status", "state"]) or "Association"
            ssid = _first_nonempty(row, ["ssid", "network"])
            bssid = _first_nonempty(row, ["bssid", "ap", "ap_id", "ap_name"])
            parts = [f"Wi-Fi {action}"]
            if ssid:
                parts.append(f"'{ssid}'")
            if location:
                parts.append(f"at {location}")
            if bssid:
                parts.append(f"[{bssid}]")
            summary = " ".join(parts)
        elif source_type == "receipt":
            merchant = _first_nonempty(row, ["merchant", "store", "vendor", "location"]) or "Merchant"
            item = _first_nonempty(row, ["item", "items", "description", "product"])
            summary = f"Receipt at {merchant}" + (f" ({item})" if item else "") + (f" — {amount}" if amount else "")
        elif source_type == "photo":
            desc = _first_nonempty(row, ["description", "caption", "filename", "note"])
            summary = f"Photo captured" + (f" — {desc}" if desc else "") + (f" [{device}]" if device else "")
        else:
            summary = _first_nonempty(row, ["summary", "event", "description", "message", "action", "details"]) or " | ".join(
                f"{k}={v}" for k, v in row.items() if v and str(k).lower() not in ("timestamp", "datetime", "time")
            )[:140]

        ev = _make_event(
            evidence_id=evidence_id,
            filename=filename,
            source_type=source_type,
            event_index=len(events) + 1,
            raw_timestamp=raw_ts,
            summary=summary,
            target_tz_offset=target_tz_offset,
            default_year=default_year,
            actor=actor,
            location=location,
            latitude=lat,
            longitude=lon,
            device=device,
            amount=amount,
            raw_snippet=", ".join(f"{k}={v}" for k, v in row.items() if v is not None),
            extracted_fields={k.strip(): (v or "").strip() for k, v in row.items() if k},
        )
        if ev:
            events.append(ev)
        else:
            warnings.append(f"Row {idx} skipped: could not parse timestamp '{raw_ts}'.")
    return events, warnings


def _parse_receipt_text(
    text: str,
    evidence_id: str,
    filename: str,
    target_tz_offset: str,
    default_year: Optional[int],
) -> Tuple[List[TimelineEvent], List[str]]:
    """Extract merchant, timestamp, total, payment method, and line items from a text receipt."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], ["Receipt text is empty."]

    merchant = ""
    address = ""
    raw_ts = ""
    total = ""
    receipt_no = ""
    payment = ""
    items: List[str] = []

    for ln in lines:
        # Merchant heuristic: explicit label or first clean non-separator line
        m_merch = re.match(r"^(?:merchant|store|vendor|business)\s*[:\-]\s*(.+)$", ln, re.IGNORECASE)
        if m_merch and not merchant:
            merchant = m_merch.group(1).strip()
            continue
        m_addr = re.match(r"^(?:address|location|branch)\s*[:\-]\s*(.+)$", ln, re.IGNORECASE)
        if m_addr and not address:
            address = m_addr.group(1).strip()
            continue
        m_rec = re.match(r"^(?:receipt|order|txn|transaction|invoice)\s*(?:#|no\.?|id)?\s*[:\-]?\s*([A-Z0-9\-]+)", ln, re.IGNORECASE)
        if m_rec and not receipt_no:
            receipt_no = m_rec.group(1).strip()
        m_tot = re.match(r"^(?:grand\s+)?total\s*[:\-]?\s*([$€£₹]?\s*\d+(?:[.,]\d{2})?)", ln, re.IGNORECASE)
        if m_tot:
            total = m_tot.group(1).strip()
            continue
        m_pay = re.match(r"^(?:paid|payment|card|tender|method)\s*[:\-]\s*(.+)$", ln, re.IGNORECASE)
        if m_pay and not payment:
            payment = m_pay.group(1).strip()
            continue
        if not raw_ts:
            m_ts = COMBINED_TS_RE.search(ln)
            if m_ts:
                raw_ts = m_ts.group(0).strip()
                continue
        if re.search(r"([$€£₹]\s*\d+\.\d{2}|\d+\.\d{2})$", ln) and not re.search(r"\b(subtotal|tax|vat|tip|change|discount)\b", ln, re.IGNORECASE):
            items.append(ln)

    if not merchant:
        for ln in lines[:4]:
            if not re.match(r"^[\-=*_#]+$", ln) and not COMBINED_TS_RE.search(ln):
                merchant = ln
                break

    if not raw_ts:
        return [], ["Could not locate a timestamp in receipt text."]

    location = merchant if not address else f"{merchant} ({address})"
    summary = f"POS Purchase at {merchant or 'Unknown Merchant'}"
    if total:
        summary += f" — Total {total}"
    if payment:
        summary += f" ({payment})"

    ev = _make_event(
        evidence_id=evidence_id,
        filename=filename,
        source_type="receipt",
        event_index=1,
        raw_timestamp=raw_ts,
        summary=summary,
        target_tz_offset=target_tz_offset,
        default_year=default_year,
        location=location,
        amount=total or None,
        device=receipt_no,
        raw_snippet=text[:450],
        extracted_fields={
            "merchant": merchant,
            "address": address,
            "receipt_number": receipt_no,
            "total": total,
            "payment": payment,
            "line_items": items[:8],
        },
    )
    return ([ev], []) if ev else ([], [f"Could not parse receipt timestamp '{raw_ts}'."])


def _parse_text_lines(
    text: str,
    evidence_id: str,
    filename: str,
    source_type: str,
    target_tz_offset: str,
    default_year: Optional[int],
) -> Tuple[List[TimelineEvent], List[str]]:
    """Parse unstructured log lines, Wi-Fi auth logs, or WhatsApp/SMS chat transcripts."""
    events: List[TimelineEvent] = []
    warnings: List[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m_ts = COMBINED_TS_RE.search(line)
        if not m_ts:
            continue
        raw_ts = m_ts.group(0).strip()
        rest = (line[: m_ts.start()] + line[m_ts.end() :]).strip(" []-:|,\t")

        location = ""
        device = ""
        actor = ""
        summary = rest or line
        fields: Dict[str, Any] = {}

        # Extract key=value tokens common in router/Wi-Fi/auth logs
        kv_matches = re.findall(r'([a-zA-Z_]+)=(?:"([^"]+)"|\'([^\']+)\'|([^\s,;]+))', line)
        if kv_matches:
            clean_kv = {k.lower(): (v1 or v2 or v3) for k, v1, v2, v3 in kv_matches}
            fields.update(clean_kv)
            location = clean_kv.get("location") or clean_kv.get("loc") or clean_kv.get("ap_location") or clean_kv.get("zone") or ""
            device = clean_kv.get("mac") or clean_kv.get("client_mac") or clean_kv.get("device") or clean_kv.get("ssid") or ""
            actor = clean_kv.get("user") or clean_kv.get("client") or clean_kv.get("hostname") or ""
            ssid = clean_kv.get("ssid", "")
            action = clean_kv.get("event") or clean_kv.get("action") or clean_kv.get("status") or ""
            bssid = clean_kv.get("bssid") or clean_kv.get("ap") or ""
            if source_type == "wifi" or ssid or "mac" in clean_kv:
                parts = ["Wi-Fi", action or "Event"]
                if ssid:
                    parts.append(f"SSID '{ssid}'")
                if location:
                    parts.append(f"at {location}")
                if bssid:
                    parts.append(f"[{bssid}]")
                summary = " ".join(parts)
                if ssid:
                    fields["ssid"] = ssid
                if bssid:
                    fields["ap"] = bssid

        # Chat transcript style: "[2026-11-14 09:15] Maya: Hey..."
        if source_type == "message" and ":" in rest and not kv_matches:
            maybe_actor, maybe_msg = rest.split(":", 1)
            if 1 <= len(maybe_actor.strip()) <= 36:
                actor = maybe_actor.strip()
                summary = f"{actor}: {maybe_msg.strip()}"
                fields["sender"] = actor
                fields["body"] = maybe_msg.strip()

        ev = _make_event(
            evidence_id=evidence_id,
            filename=filename,
            source_type=source_type,
            event_index=len(events) + 1,
            raw_timestamp=raw_ts,
            summary=summary,
            target_tz_offset=target_tz_offset,
            default_year=default_year,
            actor=actor,
            location=location,
            device=device,
            raw_snippet=line,
            extracted_fields=fields,
        )
        if ev:
            events.append(ev)
        else:
            warnings.append(f"Line {line_no}: failed to normalize timestamp '{raw_ts}'.")

    if not events:
        warnings.append("No timestamped records detected in text file.")
    return events, warnings


def parse_evidence_bytes(
    evidence_id: str,
    filename: str,
    raw_bytes: bytes,
    source_type: Optional[str] = None,
    target_tz_offset: str = "+05:30",
    default_year: Optional[int] = None,
) -> Tuple[str, str, List[TimelineEvent], str, List[str], Dict[str, Any]]:
    """Parse raw evidence file bytes into structured TimelineEvents.

    Returns:
      (detected_or_chosen_source_type, parser_used, events, raw_preview, warnings, metadata)
    """
    chosen_type = source_type if source_type in SOURCE_RELIABILITY_WEIGHTS else detect_evidence_type(filename, raw_bytes)
    lower_name = filename.lower()
    warnings: List[str] = []
    metadata: Dict[str, Any] = {}

    # Binary JPEG photo EXIF parsing
    if raw_bytes[:3] == b"\xff\xd8\xff" or (chosen_type == "photo" and lower_name.endswith((".jpg", ".jpeg"))):
        exif = extract_jpeg_exif(raw_bytes)
        metadata["exif"] = exif
        raw_preview = json.dumps(exif, indent=2) if exif else "(Binary JPEG image — no EXIF APP1 metadata block found.)"
        raw_ts = (
            exif.get("datetime_original")
            or exif.get("datetime_digitized")
            or exif.get("datetime_modified")
            or ""
        )
        if exif.get("offset_time_original") and raw_ts and "+" not in raw_ts and "-" not in raw_ts[10:]:
            raw_ts = f"{raw_ts} {exif['offset_time_original']}"
        if not raw_ts:
            warnings.append("JPEG contains no EXIF DateTimeOriginal tag.")
            return "photo", "jpeg_exif_parser", [], raw_preview, warnings, metadata

        location = exif.get("image_description") or ""
        if exif.get("user_comment") and not location:
            location = exif["user_comment"]
        cam = " ".join(x for x in (exif.get("camera_make", ""), exif.get("camera_model", "")) if x).strip()
        summary = f"Photo captured ({filename})"
        if exif.get("user_comment"):
            summary += f" — {exif['user_comment']}"
        elif location:
            summary += f" — {location}"
        if cam:
            summary += f" [{cam}]"

        ev = _make_event(
            evidence_id=evidence_id,
            filename=filename,
            source_type="photo",
            event_index=1,
            raw_timestamp=raw_ts,
            summary=summary,
            target_tz_offset=target_tz_offset,
            default_year=default_year,
            location=location,
            latitude=exif.get("latitude"),
            longitude=exif.get("longitude"),
            device=cam,
            raw_snippet=raw_preview[:450],
            extracted_fields=exif,
        )
        events = [ev] if ev else []
        if not ev:
            warnings.append(f"Could not parse EXIF timestamp '{raw_ts}'.")
        return "photo", "jpeg_exif_parser", events, raw_preview, warnings, metadata

    # Text-based evidence decoding
    text = raw_bytes.decode("utf-8", errors="replace")
    raw_preview = text[:2000]

    # JSON
    if lower_name.endswith(".json") or text.lstrip().startswith(("{", "[")):
        try:
            events, warnings = _parse_json_records(text, evidence_id, filename, chosen_type, target_tz_offset, default_year)
            return chosen_type, f"json_{chosen_type}_parser", events, raw_preview, warnings, metadata
        except json.JSONDecodeError as exc:
            warnings.append(f"JSON decode failed ({exc}); falling back to text parser.")

    # CSV / TSV
    if lower_name.endswith((".csv", ".tsv")):
        events, warnings = _parse_csv_records(text, evidence_id, filename, chosen_type, target_tz_offset, default_year)
        return chosen_type, f"csv_{chosen_type}_parser", events, raw_preview, warnings, metadata

    # Receipt text
    if chosen_type == "receipt":
        events, warnings = _parse_receipt_text(text, evidence_id, filename, target_tz_offset, default_year)
        if events:
            return chosen_type, "receipt_text_parser", events, raw_preview, warnings, metadata
        warnings.append("Structured receipt extraction found no event; falling back to line parser.")

    # Line-based log / chat / Wi-Fi parser
    events, line_warnings = _parse_text_lines(text, evidence_id, filename, chosen_type, target_tz_offset, default_year)
    warnings.extend(line_warnings)
    return chosen_type, f"text_{chosen_type}_parser", events, raw_preview, warnings, metadata
