"""Generate realistic sample digital-forensics cases, including valid EXIF JPEGs."""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent / "sample_cases"


def _rational(value: float, scale: int = 10000) -> tuple[int, int]:
    return (int(round(abs(value) * scale)), scale)


def _decimal_to_dms(val: float) -> list[tuple[int, int]]:
    a = abs(val)
    deg = int(a)
    rem = (a - deg) * 60.0
    minutes = int(rem)
    seconds = (rem - minutes) * 60.0
    return [(deg, 1), (minutes, 1), _rational(seconds, 100)]


def _build_ifd(entries: list[tuple[int, int, int, bytes]], base_offset: int, next_ifd: int = 0) -> bytes:
    """Build a little-endian TIFF IFD block and append out-of-line data."""
    header = struct.pack("<H", len(entries))
    body = bytearray()
    extra = bytearray()
    data_start = base_offset + 2 + len(entries) * 12 + 4

    for tag, ftype, count, raw_data in entries:
        if len(raw_data) <= 4:
            padded = raw_data + b"\x00" * (4 - len(raw_data))
            body += struct.pack("<HHI", tag, ftype, count) + padded
        else:
            ptr = data_start + len(extra)
            body += struct.pack("<HHII", tag, ftype, count, ptr)
            extra += raw_data
            if len(extra) % 2 == 1:
                extra += b"\x00"
    return header + bytes(body) + struct.pack("<I", next_ifd) + bytes(extra)


def create_exif_jpeg(
    out_path: Path,
    make: str,
    model: str,
    datetime_original: str,
    offset_time: str,
    description: str,
    user_comment: str,
    lat: float,
    lon: float,
) -> None:
    """Build a minimal valid JPEG containing a standards-compliant Exif APP1 TIFF block."""
    # Little-endian TIFF header: II, 0x002A, offset to IFD0 = 8
    tiff_header = b"II" + struct.pack("<HI", 42, 8)

    # First lay out IFD0 with placeholders to compute exact offsets for SubIFDs
    def enc_ascii(s: str) -> tuple[int, bytes]:
        b = s.encode("utf-8") + b"\x00"
        return len(b), b

    def enc_rationals(pairs: list[tuple[int, int]]) -> tuple[int, bytes]:
        return len(pairs), b"".join(struct.pack("<II", n, d) for n, d in pairs)

    desc_n, desc_b = enc_ascii(description)
    make_n, make_b = enc_ascii(make)
    model_n, model_b = enc_ascii(model)
    dt_n, dt_b = enc_ascii(datetime_original)
    off_n, off_b = enc_ascii(offset_time)
    comm_b = b"ASCII\x00\x00\x00" + user_comment.encode("utf-8")

    # Compute sizes deterministically
    ifd0_entry_count = 6  # ImageDesc, Make, Model, DateTime, ExifIFD, GPSIFD
    ifd0_fixed = 2 + ifd0_entry_count * 12 + 4
    def pad2(n: int) -> int:
        return n + (n % 2)

    ifd0_extra_len = pad2(desc_n) + pad2(make_n) + pad2(model_n) + pad2(dt_n)
    exif_ifd_offset = 8 + ifd0_fixed + ifd0_extra_len

    exif_entries = [
        (0x9003, 2, dt_n, dt_b),
        (0x9004, 2, dt_n, dt_b),
        (0x9011, 2, off_n, off_b),
        (0x9286, 7, len(comm_b), comm_b),
    ]
    exif_block = _build_ifd(exif_entries, exif_ifd_offset, next_ifd=0)

    gps_ifd_offset = exif_ifd_offset + len(exif_block)
    lat_ref = b"N\x00" if lat >= 0 else b"S\x00"
    lon_ref = b"E\x00" if lon >= 0 else b"W\x00"
    lat_n, lat_b = enc_rationals(_decimal_to_dms(lat))
    lon_n, lon_b = enc_rationals(_decimal_to_dms(lon))
    gps_entries = [
        (1, 2, 2, lat_ref),
        (2, 5, lat_n, lat_b),
        (3, 2, 2, lon_ref),
        (4, 5, lon_n, lon_b),
    ]
    gps_block = _build_ifd(gps_entries, gps_ifd_offset, next_ifd=0)

    ifd0_entries = [
        (0x010E, 2, desc_n, desc_b),
        (0x010F, 2, make_n, make_b),
        (0x0110, 2, model_n, model_b),
        (0x0132, 2, dt_n, dt_b),
        (0x8769, 4, 1, struct.pack("<I", exif_ifd_offset)),
        (0x8825, 4, 1, struct.pack("<I", gps_ifd_offset)),
    ]
    ifd0_block = _build_ifd(ifd0_entries, 8, next_ifd=0)

    tiff = tiff_header + ifd0_block + exif_block + gps_block
    app1_payload = b"Exif\x00\x00" + tiff
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload

    # Minimal valid 1x1 JPEG image segments
    dqt = b"\xff\xdb\x00\x43\x00" + bytes([16] * 64)
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    dht_dc = b"\xff\xc4\x00\x1f\x00" + b"\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00" + bytes(range(12))
    dht_ac = b"\xff\xc4\x00\x1f\x10" + b"\x00\x02\x01\x03\x03\x02\x04\x03\x05\x05\x04\x04\x00\x00\x01\x7d" + bytes(range(12))
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xd2\xcf\x20"
    jpeg = b"\xff\xd8" + app1 + dqt + sof0 + dht_dc + dht_ac + sos + b"\xff\xd9"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(jpeg)


def generate_harbor_office_case() -> None:
    d = BASE / "harbor_office_case"
    d.mkdir(parents=True, exist_ok=True)

    case_info = {
        "case_id": "IT-2026-041",
        "title": "Harbor Coffee vs. HQ Office Access Claim",
        "description": "An employee claims they worked remotely from Harbor Coffee Shop all morning and never connected to the office Wi-Fi network.",
        "investigator": "Analyst R. Nair",
        "claim": {
            "statement": "I was at Harbor Coffee Shop from 09:00 to 10:30 on 2026-11-14 and never connected to the office Wi-Fi.",
            "date": "2026-11-14",
            "start_time": "09:00",
            "end_time": "10:30",
            "location": "Harbor Coffee Shop",
            "location_aliases": ["Harbor Coffee", "Harbor Cafe", "HarborGuest-WiFi"],
            "negated_terms": ["office wi-fi", "hq-corp", "north tower office"],
            "keywords": ["coffee", "latte", "wifi"],
            "subject": "Jordan Patel",
            "timezone_offset": "+05:30",
            "window_buffer_minutes": 15,
            "gap_threshold_minutes": 30,
            "reference_lat": 12.9352,
            "reference_lon": 77.6245,
            "max_location_radius_km": 1.2,
        },
        "evidence_files": [
            {"filename": "sms_messages.csv", "source_type": "message"},
            {"filename": "wifi_access.log", "source_type": "wifi"},
            {"filename": "coffee_receipt.txt", "source_type": "receipt"},
            {"filename": "street_photo.jpg", "source_type": "photo"},
        ],
    }
    (d / "case_info.json").write_text(json.dumps(case_info, indent=2), encoding="utf-8")

    sms = """timestamp,sender,recipient,message,location,device
2026-11-14 08:42:10+05:30,Jordan Patel,Maya Sen,"Heading out for morning coffee before the sprint call.",,Pixel-8-JP
2026-11-14 09:21:44+05:30,Jordan Patel,Maya Sen,"Still at Harbor Coffee Shop reviewing the deck.",,Pixel-8-JP
2026-11-14 09:56:05+05:30,Maya Sen,Jordan Patel,"Did you grab the signed drive from the 4th floor?",,iPhone-15-MS
2026-11-14 10:11:30+05:30,Jordan Patel,Maya Sen,"Give me 15 mins, wrapping up at the cafe.",,Pixel-8-JP
2026-11-14 11:02:18+05:30,Jordan Patel,Maya Sen,"Back home now, sending notes shortly.",,Pixel-8-JP
"""
    (d / "sms_messages.csv").write_text(sms, encoding="utf-8")

    # Note: Wi-Fi log timestamps are in UTC to showcase automatic timezone normalization!
    # 03:38 UTC = 09:08 IST (+05:30)
    # 04:22 UTC = 09:52 IST (+05:30)
    # 04:39 UTC = 10:09 IST (+05:30)
    wifi = """# Corporate & Guest WLAN Controller Auth Log (UTC)
2026-11-14T03:38:12Z event=ASSOCIATED user="jpatel" mac=A4:C3:F0:88:12:4D ssid="HarborGuest-WiFi" ap=AP-HBR-01 location="Harbor Coffee Shop" rssi=-61
2026-11-14T03:54:05Z event=ROAM user="jpatel" mac=A4:C3:F0:88:12:4D ssid="HarborGuest-WiFi" ap=AP-HBR-02 location="Harbor Coffee Shop" rssi=-66
2026-11-14T04:01:40Z event=DISASSOCIATED user="jpatel" mac=A4:C3:F0:88:12:4D ssid="HarborGuest-WiFi" ap=AP-HBR-02 location="Harbor Coffee Shop"
2026-11-14T04:22:19Z event=AUTHENTICATED user="jpatel" mac=A4:C3:F0:88:12:4D ssid="HQ-Corp-5G" ap=AP-NT4-09 location="North Tower Office" rssi=-52
2026-11-14T04:39:51Z event=DISASSOCIATED user="jpatel" mac=A4:C3:F0:88:12:4D ssid="HQ-Corp-5G" ap=AP-NT4-09 location="North Tower Office"
"""
    (d / "wifi_access.log").write_text(wifi, encoding="utf-8")

    receipt = """========================================
Merchant: Harbor Coffee Shop
Address: 18 Marina Promenade
Receipt #: HCS-88241
Date: 2026-11-14 09:12:34 +05:30
----------------------------------------
1x Cold Brew Latte              $4.50
1x Almond Croissant             $2.35
----------------------------------------
Subtotal:                       $6.85
Tax:                            $0.00
Total: $6.85
Payment: Visa Debit ****4419 (Tap)
========================================
"""
    (d / "coffee_receipt.txt").write_text(receipt, encoding="utf-8")

    # Photo EXIF taken near North Tower Office (4.8 km from Harbor Coffee!) at 10:04:15 IST
    create_exif_jpeg(
        out_path=d / "street_photo.jpg",
        make="Google",
        model="Pixel 8",
        datetime_original="2026:11:14 10:04:15",
        offset_time="+05:30",
        description="North Tower Office Lobby Entrance",
        user_comment="North Tower Office",
        lat=12.9784,
        lon=77.6408,
    )


def generate_library_alibi_case() -> None:
    d = BASE / "library_alibi_case"
    d.mkdir(parents=True, exist_ok=True)

    case_info = {
        "case_id": "IT-2026-052",
        "title": "Central Library Study Alibi",
        "description": "Verification of a student's statement claiming continuous presence at Central Library during an alleged incident at South Warehouse.",
        "investigator": "Analyst S. Verma",
        "claim": {
            "statement": "I stayed at Central Library from 14:00 to 16:00 on 2026-11-18 and did not visit South Warehouse.",
            "date": "2026-11-18",
            "start_time": "14:00",
            "end_time": "16:00",
            "location": "Central Library",
            "location_aliases": ["Central Library Floor 2", "Reading Room", "CampusLib-WiFi"],
            "negated_terms": ["south warehouse", "warehouse bay"],
            "keywords": ["thesis", "notes", "library"],
            "subject": "Elena Brooks",
            "timezone_offset": "+05:30",
            "window_buffer_minutes": 15,
            "gap_threshold_minutes": 30,
            "reference_lat": 12.9716,
            "reference_lon": 77.5946,
            "max_location_radius_km": 1.0,
        },
        "evidence_files": [
            {"filename": "chat_export.json", "source_type": "message"},
            {"filename": "campus_wifi.csv", "source_type": "wifi"},
            {"filename": "bookstore_receipt.txt", "source_type": "receipt"},
            {"filename": "library_photo.jpg", "source_type": "photo"},
        ],
    }
    (d / "case_info.json").write_text(json.dumps(case_info, indent=2), encoding="utf-8")

    chat = {
        "thread": "Thesis Group",
        "messages": [
            {
                "timestamp": "2026-11-18T13:52:00+05:30",
                "sender": "Elena Brooks",
                "recipient": "Thesis Group",
                "body": "Just got a desk on Floor 2 of Central Library.",
                "location": "",
            },
            {
                "timestamp": "2026-11-18T14:25:10+05:30",
                "sender": "Elena Brooks",
                "recipient": "Thesis Group",
                "body": "Uploaded chapter 3 notes to the shared folder.",
                "location": "",
            },
            {
                "timestamp": "2026-11-18T15:44:22+05:30",
                "sender": "Dev Rao",
                "recipient": "Elena Brooks",
                "body": "Got the PDF, thanks! Still in the reading room?",
                "location": "",
            },
            {
                "timestamp": "2026-11-18T15:47:05+05:30",
                "sender": "Elena Brooks",
                "recipient": "Dev Rao",
                "body": "Yes, packing up around 16:00.",
                "location": "",
            },
        ],
    }
    (d / "chat_export.json").write_text(json.dumps(chat, indent=2), encoding="utf-8")

    wifi = """timestamp,event,user,mac,ssid,ap,location
2026-11-18 14:04:11+05:30,ASSOCIATED,ebrooks,DC:A6:32:14:9B:02,CampusLib-WiFi,LIB-2F-04,Central Library Floor 2
2026-11-18 14:32:50+05:30,ROAM,ebrooks,DC:A6:32:14:9B:02,CampusLib-WiFi,LIB-CAFE-01,Central Library Kiosk
2026-11-18 15:01:15+05:30,ROAM,ebrooks,DC:A6:32:14:9B:02,CampusLib-WiFi,LIB-2F-04,Central Library Reading Room
2026-11-18 15:39:44+05:30,ROAM,ebrooks,DC:A6:32:14:9B:02,CampusLib-WiFi,LIB-2F-05,Central Library Floor 2
2026-11-18 15:58:09+05:30,DISASSOCIATED,ebrooks,DC:A6:32:14:9B:02,CampusLib-WiFi,LIB-2F-05,Central Library Floor 2
"""
    (d / "campus_wifi.csv").write_text(wifi, encoding="utf-8")

    receipt = """----------------------------------------
Merchant: Central Library Kiosk & Press
Location: Central Library Atrium
Receipt #: CLK-19304
2026-11-18 14:42:08 +05:30
1x Filter Coffee                $2.25
1x Binding & Print (24 pgs)     $4.80
Total: $7.05
Payment: Campus Card ****7821
----------------------------------------
"""
    (d / "bookstore_receipt.txt").write_text(receipt, encoding="utf-8")

    create_exif_jpeg(
        out_path=d / "library_photo.jpg",
        make="Apple",
        model="iPhone 15",
        datetime_original="2026:11:18 15:18:40",
        offset_time="+05:30",
        description="Central Library Reading Room",
        user_comment="Central Library Desk 2B",
        lat=12.9718,
        lon=77.5949,
    )


if __name__ == "__main__":
    generate_harbor_office_case()
    generate_library_alibi_case()
    print(f"Generated sample cases in {BASE}")
