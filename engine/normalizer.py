"""Timestamp normalization, timezone conversion, and geo/location utilities."""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple


MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "sept": 9, "oct": 10, "nov": 11, "dec": 12,
}


def parse_tz_offset(offset_str: str) -> timezone:
    """Parse strings like '+05:30', '-0400', 'UTC', 'Z' into a datetime.timezone."""
    if not offset_str:
        return timezone.utc
    s = offset_str.strip().upper()
    if s in ("Z", "UTC", "GMT"):
        return timezone.utc
    m = re.match(r"^([+-])(\d{1,2}):?(\d{2})$", s)
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    hours = int(m.group(2))
    minutes = int(m.group(3))
    return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))


def format_tz_offset(tz: timezone) -> str:
    offset = tz.utcoffset(None)
    if offset is None or offset == timedelta(0):
        return "UTC"
    total_minutes = int(offset.total_seconds() // 60)
    sign = "+" if total_minutes >= 0 else "-"
    total_minutes = abs(total_minutes)
    return f"UTC{sign}{total_minutes // 60:02d}:{total_minutes % 60:02d}"


def parse_timestamp(
    raw: str,
    target_tz_offset: str = "+05:30",
    default_year: Optional[int] = None,
) -> Tuple[Optional[datetime], str]:
    """Parse common forensic timestamp formats and convert to target timezone.

    Returns (aware_datetime_in_target_tz, timezone_note).
    """
    if not raw:
        return None, "missing"
    text = str(raw).strip()
    if not text:
        return None, "missing"

    target_tz = parse_tz_offset(target_tz_offset)
    target_label = format_tz_offset(target_tz)

    # Numeric Unix epoch seconds or milliseconds
    if re.match(r"^\d{10}(\.\d+)?$", text):
        dt = datetime.fromtimestamp(float(text), tz=timezone.utc).astimezone(target_tz)
        return dt, f"epoch UTC -> {target_label}"
    if re.match(r"^\d{13}$", text):
        dt = datetime.fromtimestamp(int(text) / 1000.0, tz=timezone.utc).astimezone(target_tz)
        return dt, f"epoch-ms UTC -> {target_label}"

    # ISO-8601 (handling trailing Z or space separator)
    iso_candidate = text
    if iso_candidate.endswith("Z") or iso_candidate.endswith("z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            orig_tz = format_tz_offset(dt.tzinfo if isinstance(dt.tzinfo, timezone) else timezone(dt.utcoffset() or timedelta(0)))
            converted = dt.astimezone(target_tz)
            if orig_tz == target_label:
                return converted, target_label
            return converted, f"{orig_tz} -> {target_label}"
        return dt.replace(tzinfo=target_tz), f"assumed {target_label}"
    except ValueError:
        pass

    # Explicit common datetime formats
    formats = [
        "%Y:%m:%d %H:%M:%S %z",     # EXIF DateTimeOriginal with separated offset
        "%Y:%m:%d %H:%M:%S%z",
        "%Y:%m:%d %H:%M:%S",        # EXIF DateTimeOriginal
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
        "%Y-%m-%d %I:%M:%S %p",
        "%Y-%m-%d %I:%M %p",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %I:%M %p",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d %b %Y %H:%M:%S",
        "%d %b %Y %H:%M",
        "%b %d, %Y %I:%M %p",
        "%b %d, %Y %H:%M:%S",
        "%b %d %Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S UTC",
        "%Y-%m-%d %H:%M:%S UTC",
    ]
    cleaned = re.sub(r"\s+", " ", text).strip()
    is_utc_suffix = bool(re.search(r"\b(UTC|GMT)\b$", cleaned, re.IGNORECASE))
    cleaned_no_utc = re.sub(r"\s+(UTC|GMT)$", "", cleaned, flags=re.IGNORECASE)

    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned_no_utc if is_utc_suffix else cleaned, fmt)
            if dt.tzinfo is not None:
                orig_tz = format_tz_offset(timezone(dt.utcoffset() or timedelta(0)))
                return dt.astimezone(target_tz), f"{orig_tz} -> {target_label}"
            if is_utc_suffix:
                return dt.replace(tzinfo=timezone.utc).astimezone(target_tz), f"UTC -> {target_label}"
            return dt.replace(tzinfo=target_tz), f"assumed {target_label}"
        except ValueError:
            continue

    # Syslog format: "Nov 14 09:24:12" (no year)
    m = re.match(r"^([A-Za-z]{3,4})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", cleaned)
    if m and m.group(1).lower() in MONTH_MAP:
        year = default_year or datetime.now().year
        dt = datetime(
            year,
            MONTH_MAP[m.group(1).lower()],
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            tzinfo=target_tz,
        )
        return dt, f"syslog (year {year}, assumed {target_label})"

    return None, "unparsed"


def normalize_location(value: str) -> str:
    """Normalize a location or venue label for reliable matching."""
    if not value:
        return ""
    s = value.lower().strip()
    s = re.sub(r"[_\-/]+", " ", s)
    s = re.sub(r"[^a-z0-9\s]", "", s)
    s = re.sub(r"\b(the|at|near|inc|llc|ltd|branch|store|shop|wifi|ap|ssid)\b", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two GPS points."""
    r = 6371.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def format_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return ""
    total = int(round(abs(seconds)))
    if total < 60:
        return f"{total}s"
    minutes, sec = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m" if sec == 0 else f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m" if minutes else f"{hours}h"
