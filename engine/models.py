"""Core data models for InvestiTrace."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


SOURCE_RELIABILITY_WEIGHTS: Dict[str, float] = {
    "wifi": 1.00,
    "receipt": 1.00,
    "photo": 0.90,
    "log": 0.85,
    "message": 0.65,
    "unknown": 0.50,
}

SOURCE_LABELS: Dict[str, str] = {
    "message": "Message Record",
    "wifi": "Wi-Fi Log",
    "receipt": "Receipt / Transaction",
    "photo": "Photo Record / EXIF",
    "log": "System Log",
    "unknown": "Unclassified Evidence",
}


@dataclass
class EvidenceFile:
    evidence_id: str
    filename: str
    source_type: str
    sha256: str
    size_bytes: int
    ingested_at: str
    raw_preview: str
    event_count: int = 0
    parser_used: str = "generic"
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["source_label"] = SOURCE_LABELS.get(self.source_type, "Unclassified Evidence")
        data["reliability_weight"] = SOURCE_RELIABILITY_WEIGHTS.get(self.source_type, 0.50)
        return data


@dataclass
class TimelineEvent:
    event_id: str
    evidence_id: str
    source_file: str
    source_type: str
    timestamp_iso: str            # Normalized ISO-8601 (local-naive or offset-aware converted to display tz)
    timestamp_epoch: float        # Unix epoch seconds for deterministic sorting & delta math
    raw_timestamp: str            # Original timestamp string from evidence file
    timezone_note: str            # e.g. "UTC+05:30", "UTC -> +05:30", "assumed local"
    summary: str
    actor: str = ""
    location: str = ""
    location_normalized: str = ""
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    device: str = ""
    amount: Optional[str] = None
    raw_snippet: str = ""
    extracted_fields: Dict[str, Any] = field(default_factory=dict)
    correlation_status: str = "context"  # corroborates | contradicts | partial | context
    correlation_reason: str = ""
    confidence_weight: float = 0.5
    delta_prev_seconds: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["source_label"] = SOURCE_LABELS.get(self.source_type, "Unclassified Evidence")
        return data


@dataclass
class Claim:
    statement: str
    date: str = ""                # YYYY-MM-DD
    start_time: str = ""          # HH:MM (24h)
    end_time: str = ""            # HH:MM (24h)
    location: str = ""            # Primary claimed location
    location_aliases: List[str] = field(default_factory=list)
    negated_terms: List[str] = field(default_factory=list)   # e.g. ["office", "hq-corp", "warehouse"]
    keywords: List[str] = field(default_factory=list)
    subject: str = ""
    timezone_offset: str = "+05:30"
    window_buffer_minutes: int = 15
    gap_threshold_minutes: int = 30
    reference_lat: Optional[float] = None
    reference_lon: Optional[float] = None
    max_location_radius_km: float = 1.5

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Claim":
        def _split_list(val: Any) -> List[str]:
            if isinstance(val, list):
                return [str(x).strip() for x in val if str(x).strip()]
            if isinstance(val, str):
                return [x.strip() for x in val.split(",") if x.strip()]
            return []

        lat = data.get("reference_lat")
        lon = data.get("reference_lon")
        try:
            lat = float(lat) if lat not in (None, "") else None
        except (ValueError, TypeError):
            lat = None
        try:
            lon = float(lon) if lon not in (None, "") else None
        except (ValueError, TypeError):
            lon = None

        return cls(
            statement=str(data.get("statement", "")).strip(),
            date=str(data.get("date", "")).strip(),
            start_time=str(data.get("start_time", "")).strip(),
            end_time=str(data.get("end_time", "")).strip(),
            location=str(data.get("location", "")).strip(),
            location_aliases=_split_list(data.get("location_aliases", [])),
            negated_terms=_split_list(data.get("negated_terms", [])),
            keywords=_split_list(data.get("keywords", [])),
            subject=str(data.get("subject", "")).strip(),
            timezone_offset=str(data.get("timezone_offset", "+05:30")).strip() or "+05:30",
            window_buffer_minutes=max(0, int(data.get("window_buffer_minutes", 15) or 0)),
            gap_threshold_minutes=max(5, int(data.get("gap_threshold_minutes", 30) or 30)),
            reference_lat=lat,
            reference_lon=lon,
            max_location_radius_km=float(data.get("max_location_radius_km", 1.5) or 1.5),
        )


@dataclass
class Finding:
    finding_id: str
    category: str   # corroboration | contradiction | conflict | gap | clock_note | convergence | negation_violation
    severity: str   # high | medium | low | positive | info
    title: str
    detail: str
    timestamp_iso: str = ""
    event_ids: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AssessmentResult:
    verdict: str            # CORROBORATED | PARTIALLY_SUPPORTED | CONTRADICTED | INSUFFICIENT_EVIDENCE
    verdict_label: str
    confidence_score: int   # 0-100 deterministic analytical confidence
    support_weight: float
    contradiction_weight: float
    coverage_percent: int
    executive_summary: str
    rationale_lines: List[str]
    disclaimer: str
    stats: Dict[str, Any]
    findings: List[Finding]
    gaps: List[Dict[str, Any]]
    claim_window: Dict[str, Any]
    methodology: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "confidence_score": self.confidence_score,
            "support_weight": round(self.support_weight, 2),
            "contradiction_weight": round(self.contradiction_weight, 2),
            "coverage_percent": self.coverage_percent,
            "executive_summary": self.executive_summary,
            "rationale_lines": self.rationale_lines,
            "disclaimer": self.disclaimer,
            "stats": self.stats,
            "findings": [f.to_dict() for f in self.findings],
            "gaps": self.gaps,
            "claim_window": self.claim_window,
            "methodology": self.methodology,
        }
