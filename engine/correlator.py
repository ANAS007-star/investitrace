"""Explainable, deterministic claim-vs-evidence correlation engine."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import (
    AssessmentResult,
    Claim,
    Finding,
    SOURCE_RELIABILITY_WEIGHTS,
    TimelineEvent,
)
from .normalizer import (
    format_duration,
    haversine_km,
    normalize_location,
    parse_tz_offset,
)


DISCLAIMER_TEXT = (
    "Preliminary Analytical Assessment — For Investigative Triage Only. "
    "InvestiTrace correlates extracted timestamps, locations, and metadata across provided files "
    "using transparent rule-based logic. It does not authenticate source integrity, rule out clock "
    "manipulation or device sharing, or constitute a definitive legal or forensic conclusion. "
    "All findings must be independently verified by a qualified digital-forensics examiner."
)


def parse_claim_text(statement: str, timezone_offset: str = "+05:30") -> Dict[str, Any]:
    """Extract structured claim fields (date, time window, location, negated terms) from prose."""
    text = (statement or "").strip()
    result: Dict[str, Any] = {
        "statement": text,
        "date": "",
        "start_time": "",
        "end_time": "",
        "location": "",
        "negated_terms": [],
        "keywords": [],
        "timezone_offset": timezone_offset,
    }
    if not text:
        return result

    # Date: YYYY-MM-DD
    m_date = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if m_date:
        result["date"] = m_date.group(1)

    # Time window: "from 09:00 to 10:30", "between 09:00 and 10:30", "09:00-10:30"
    m_win = re.search(
        r"(?:from|between)?\s*(\d{1,2}:\d{2}(?:\s*[ap]\.?m\.?)?)\s*(?:to|and|-|–|until)\s*(\d{1,2}:\d{2}(?:\s*[ap]\.?m\.?)?)",
        text,
        re.IGNORECASE,
    )
    if m_win:
        result["start_time"] = _to_24h(m_win.group(1))
        result["end_time"] = _to_24h(m_win.group(2))

    # Primary location: "at Harbor Coffee Shop", "in Central Library"
    m_loc = re.search(
        r"\b(?:was|stayed|remained|worked|met|visited|present|been)\s+(?:at|in|inside)\s+(?:the\s+)?([A-Za-z0-9 '&\-]+?)(?=\s+(?:from|between|on|until|and|never|without|,|\.|$))",
        text,
        re.IGNORECASE,
    )
    if not m_loc:
        m_loc = re.search(
            r"\b(?:at|in)\s+(?:the\s+)?([A-Z][A-Za-z0-9 '&\-]+?)(?=\s+(?:from|between|on|until|and|never|,|\.|$))",
            text,
        )
    if m_loc:
        result["location"] = m_loc.group(1).strip(" .,'")

    # Negative assertions: "never connected to the office Wi-Fi", "did not visit warehouse"
    neg_terms: List[str] = []
    for m_neg in re.finditer(
        r"\b(?:never|didn't|did not|was not|wasn't|no)\s+(?:connected to|logged into|went to|visited|entered|at|near|used)\s+(?:the\s+)?([A-Za-z0-9 '&\-]+?)(?=\s*(?:,|;|\.|and\b|or\b|during\b|until\b|$))",
        text,
        re.IGNORECASE,
    ):
        phrase = m_neg.group(1).strip(" .,'").lower()
        if phrase:
            neg_terms.append(phrase)
    result["negated_terms"] = list(dict.fromkeys(neg_terms))

    return result


def _to_24h(raw_time: str) -> str:
    s = raw_time.strip().lower().replace(".", "")
    m = re.match(r"^(\d{1,2}):(\d{2})\s*(am|pm)?$", s)
    if not m:
        return raw_time.strip()
    h, mn, mer = int(m.group(1)), int(m.group(2)), m.group(3)
    if mer == "pm" and h < 12:
        h += 12
    elif mer == "am" and h == 12:
        h = 0
    return f"{h:02d}:{mn:02d}"


def _build_window_bounds(
    claim: Claim, events: List[TimelineEvent]
) -> Tuple[Optional[datetime], Optional[datetime], Optional[datetime], Optional[datetime]]:
    """Return (strict_start, strict_end, buffered_start, buffered_end) in claim timezone."""
    if not claim.start_time or not claim.end_time:
        return None, None, None, None

    date_str = claim.date
    if not date_str and events:
        date_str = events[0].timestamp_iso[:10]
    if not date_str:
        return None, None, None, None

    tz = parse_tz_offset(claim.timezone_offset)
    try:
        start_dt = datetime.strptime(f"{date_str} {claim.start_time}", "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        end_dt = datetime.strptime(f"{date_str} {claim.end_time}", "%Y-%m-%d %H:%M").replace(tzinfo=tz)
    except ValueError:
        return None, None, None, None

    if end_dt <= start_dt:
        end_dt += timedelta(days=1)

    buf = timedelta(minutes=claim.window_buffer_minutes)
    return start_dt, end_dt, start_dt - buf, end_dt + buf


def _location_tokens(value: str) -> Set[str]:
    norm = normalize_location(value)
    return {t for t in norm.split() if len(t) >= 3}


def _matches_claimed_location(event: TimelineEvent, claim: Claim) -> Tuple[bool, str]:
    """Check if an event matches the claimed location by alias/token or GPS proximity."""
    candidates = [claim.location] + list(claim.location_aliases)
    candidates = [c for c in candidates if c.strip()]

    # GPS check takes priority when both reference coordinates and event coordinates exist
    if (
        claim.reference_lat is not None
        and claim.reference_lon is not None
        and event.latitude is not None
        and event.longitude is not None
    ):
        dist = haversine_km(claim.reference_lat, claim.reference_lon, event.latitude, event.longitude)
        if dist <= claim.max_location_radius_km:
            return True, f"GPS within {dist:.2f} km of claimed location"
        return False, f"GPS is {dist:.2f} km away from claimed location"

    if not candidates:
        return False, ""

    haystack_loc = normalize_location(event.location)
    haystack_full = normalize_location(f"{event.location} {event.summary}")
    haystack_tokens = _location_tokens(haystack_loc)

    for cand in candidates:
        cnorm = normalize_location(cand)
        if not cnorm:
            continue
        ctokens = _location_tokens(cand)
        if haystack_loc and (cnorm in haystack_loc or haystack_loc in cnorm):
            return True, f"matches claimed location '{cand}'"
        if cnorm in haystack_full and len(cnorm) >= 5:
            return True, f"references claimed location '{cand}'"
        if haystack_tokens and ctokens and (len(ctokens & haystack_tokens) >= min(2, len(ctokens))):
            return True, f"shares location tokens with '{cand}'"

    return False, ""


def _matches_negated_term(event: TimelineEvent, claim: Claim) -> Optional[str]:
    """Return the negated term if the event appears to violate a negative assertion."""
    if not claim.negated_terms:
        return None
    blob = f"{event.location} {event.summary} {event.device} {event.raw_snippet}".lower()
    blob_norm = normalize_location(blob)
    for term in claim.negated_terms:
        t_clean = term.strip().lower()
        t_norm = normalize_location(t_clean)
        if t_clean and t_clean in blob:
            return term
        if t_norm and len(t_norm) >= 4 and t_norm in blob_norm:
            return term
    return None


def _is_distinct_other_location(event: TimelineEvent, claim: Claim) -> bool:
    """Return True if the event carries a concrete location distinct from the claimed location."""
    if not claim.location and claim.reference_lat is None:
        return False
    # If GPS strongly differs, definitely distinct
    if (
        claim.reference_lat is not None
        and claim.reference_lon is not None
        and event.latitude is not None
        and event.longitude is not None
    ):
        dist = haversine_km(claim.reference_lat, claim.reference_lon, event.latitude, event.longitude)
        if dist > max(claim.max_location_radius_km, 0.75):
            return True
    if not event.location_normalized:
        return False
    matched, _ = _matches_claimed_location(event, claim)
    return not matched


def _is_self_claim_message(event: TimelineEvent) -> bool:
    """Identify outgoing/unverified text claims mentioning a location (lower evidentiary certainty)."""
    if event.source_type != "message":
        return False
    # If a message explicitly has no location field, it only references a location in text
    return not bool(event.location)


def assess_claim(events: List[TimelineEvent], claim: Claim) -> AssessmentResult:
    """Sort timeline, evaluate each event against the claim, detect conflicts & gaps, and score."""
    # 1. Sort deterministically by Unix epoch, then evidence_id
    ordered = sorted(events, key=lambda e: (e.timestamp_epoch, e.evidence_id, e.event_id))

    # Compute time deltas between adjacent events
    prev_epoch: Optional[float] = None
    for ev in ordered:
        ev.delta_prev_seconds = (ev.timestamp_epoch - prev_epoch) if prev_epoch is not None else None
        prev_epoch = ev.timestamp_epoch
        ev.correlation_status = "context"
        ev.correlation_reason = "Outside claim window"
        ev.confidence_weight = SOURCE_RELIABILITY_WEIGHTS.get(ev.source_type, 0.5)

    strict_start, strict_end, buf_start, buf_end = _build_window_bounds(claim, ordered)

    findings: List[Finding] = []
    gaps: List[Dict[str, Any]] = []
    f_counter = 1

    def add_finding(
        category: str,
        severity: str,
        title: str,
        detail: str,
        timestamp_iso: str = "",
        event_ids: Optional[List[str]] = None,
        evidence_ids: Optional[List[str]] = None,
    ) -> None:
        nonlocal f_counter
        findings.append(
            Finding(
                finding_id=f"F-{f_counter:02d}",
                category=category,
                severity=severity,
                title=title,
                detail=detail,
                timestamp_iso=timestamp_iso,
                event_ids=event_ids or [],
                evidence_ids=sorted(set(evidence_ids or [])),
            )
        )
        f_counter += 1

    in_window: List[TimelineEvent] = []
    corroborating: List[TimelineEvent] = []
    contradicting: List[TimelineEvent] = []
    partial_events: List[TimelineEvent] = []
    support_weight = 0.0
    contradiction_weight = 0.0
    negation_hits = 0

    for ev in ordered:
        ev_dt = datetime.fromisoformat(ev.timestamp_iso)
        inside_strict = bool(strict_start and strict_end and strict_start <= ev_dt <= strict_end)
        inside_buffered = bool(buf_start and buf_end and buf_start <= ev_dt <= buf_end)
        if not strict_start:
            # If investigator gave no time window, evaluate all events
            inside_strict = True
            inside_buffered = True

        if not inside_buffered:
            ev.correlation_status = "context"
            ev.correlation_reason = "Outside claimed time window (± buffer)"
            continue

        in_window.append(ev)
        weight = SOURCE_RELIABILITY_WEIGHTS.get(ev.source_type, 0.5)
        if not inside_strict:
            weight *= 0.65  # Reduced weight in boundary buffer zone

        # Check negative assertion violation first
        violated_term = _matches_negated_term(ev, claim)
        if violated_term:
            ev.correlation_status = "contradicts"
            distinct_loc = _is_distinct_other_location(ev, claim)
            extra_loc = ""
            if distinct_loc:
                other_loc = ev.location or f"GPS ({ev.latitude}, {ev.longitude})"
                extra_loc = f" and places activity at '{other_loc}' instead of '{claim.location}'"
            ev.correlation_reason = f"Matches negated claim term '{violated_term}' during claim window{extra_loc}"
            contradicting.append(ev)
            contradiction_weight += weight * 1.25
            negation_hits += 1
            add_finding(
                category="negation_violation",
                severity="high",
                title=f"Negated assertion contradicted: '{violated_term}'",
                detail=f"{ev.source_file} ({ev.evidence_id}) records '{ev.summary}' at {ev.timestamp_iso[11:16]}, conflicting with the claim's statement excluding '{violated_term}'{extra_loc}.",
                timestamp_iso=ev.timestamp_iso,
                event_ids=[ev.event_id],
                evidence_ids=[ev.evidence_id],
            )
            if distinct_loc:
                other_loc = ev.location or f"GPS ({ev.latitude}, {ev.longitude})"
                add_finding(
                    category="contradiction",
                    severity="high",
                    title=f"Location conflict during claim window ({other_loc})",
                    detail=f"{ev.source_file} ({ev.evidence_id}) places activity at '{other_loc}' at {ev.timestamp_iso[11:16]}, conflicting with claimed location '{claim.location}'.",
                    timestamp_iso=ev.timestamp_iso,
                    event_ids=[ev.event_id],
                    evidence_ids=[ev.evidence_id],
                )
            continue

        # Check location match / mismatch
        loc_match, loc_reason = _matches_claimed_location(ev, claim)
        if loc_match:
            if _is_self_claim_message(ev):
                ev.correlation_status = "partial"
                ev.correlation_reason = f"Self-reported message {loc_reason} (lower independent weight)"
                partial_events.append(ev)
                support_weight += weight * 0.5
            else:
                ev.correlation_status = "corroborates"
                ev.correlation_reason = (
                    f"{loc_reason.capitalize()} inside claim window"
                    if inside_strict
                    else f"{loc_reason.capitalize()} within ±{claim.window_buffer_minutes}m buffer"
                )
                corroborating.append(ev)
                support_weight += weight
            continue

        if _is_distinct_other_location(ev, claim):
            ev.correlation_status = "contradicts"
            other_loc = ev.location or f"GPS ({ev.latitude}, {ev.longitude})"
            ev.correlation_reason = f"Location conflict: recorded at '{other_loc}' instead of '{claim.location}'"
            contradicting.append(ev)
            contradiction_weight += weight
            add_finding(
                category="contradiction",
                severity="high",
                title=f"Location conflict during claim window ({other_loc})",
                detail=f"{ev.source_file} ({ev.evidence_id}) places activity at '{other_loc}' at {ev.timestamp_iso[11:16]}, conflicting with claimed location '{claim.location}'.",
                timestamp_iso=ev.timestamp_iso,
                event_ids=[ev.event_id],
                evidence_ids=[ev.evidence_id],
            )
            continue

        # Check keyword match inside claim window
        if claim.keywords:
            blob = f"{ev.summary} {ev.raw_snippet}".lower()
            matched_kw = [kw for kw in claim.keywords if kw.lower() in blob]
            if matched_kw:
                ev.correlation_status = "partial"
                ev.correlation_reason = f"Matches claim keyword(s): {', '.join(matched_kw)}"
                partial_events.append(ev)
                support_weight += weight * 0.4
                continue

        ev.correlation_status = "context"
        ev.correlation_reason = "In window; no explicit location/term match or conflict"

    # 2. Cross-source corroboration summary findings
    if corroborating:
        by_source: Dict[str, List[TimelineEvent]] = {}
        for ev in corroborating:
            by_source.setdefault(ev.source_type, []).append(ev)
        if len(by_source) >= 2:
            src_names = ", ".join(sorted(by_source.keys()))
            add_finding(
                category="convergence",
                severity="positive",
                title=f"Multi-source convergence ({len(by_source)} independent source types)",
                detail=f"{len(corroborating)} events across [{src_names}] consistently align with '{claim.location or 'claimed statement'}' during the claim window.",
                timestamp_iso=corroborating[0].timestamp_iso,
                event_ids=[e.event_id for e in corroborating],
                evidence_ids=[e.evidence_id for e in corroborating],
            )
        else:
            add_finding(
                category="corroboration",
                severity="positive",
                title=f"Single-source corroboration ({len(corroborating)} event(s))",
                detail=f"Events from {', '.join(by_source.keys())} support the claimed location, though additional independent sources are recommended.",
                timestamp_iso=corroborating[0].timestamp_iso,
                event_ids=[e.event_id for e in corroborating],
                evidence_ids=[e.evidence_id for e in corroborating],
            )

    # 3. Impossible travel / rapid conflicting location transition detection
    geo_or_loc_events = [e for e in ordered if e.location_normalized or (e.latitude is not None and e.longitude is not None)]
    for prev_ev, curr_ev in zip(geo_or_loc_events, geo_or_loc_events[1:]):
        dt_sec = curr_ev.timestamp_epoch - prev_ev.timestamp_epoch
        if dt_sec <= 0 or dt_sec > 3600:
            continue
        if (
            prev_ev.latitude is not None
            and prev_ev.longitude is not None
            and curr_ev.latitude is not None
            and curr_ev.longitude is not None
        ):
            dist_km = haversine_km(prev_ev.latitude, prev_ev.longitude, curr_ev.latitude, curr_ev.longitude)
            speed_kmh = dist_km / (dt_sec / 3600.0)
            if dist_km >= 1.5 and speed_kmh > 100.0:
                add_finding(
                    category="conflict",
                    severity="high",
                    title=f"Rapid/implausible transition ({dist_km:.1f} km in {format_duration(dt_sec)})",
                    detail=f"Implied speed {speed_kmh:.0f} km/h between {prev_ev.event_id} ({prev_ev.location or 'GPS'}) and {curr_ev.event_id} ({curr_ev.location or 'GPS'}). May indicate device sharing, VPN/spoofing, or clock drift.",
                    timestamp_iso=curr_ev.timestamp_iso,
                    event_ids=[prev_ev.event_id, curr_ev.event_id],
                    evidence_ids=[prev_ev.evidence_id, curr_ev.evidence_id],
                )
        elif (
            prev_ev.location_normalized
            and curr_ev.location_normalized
            and prev_ev.location_normalized != curr_ev.location_normalized
            and dt_sec <= 600
            and (prev_ev.correlation_status in ("corroborates", "contradicts") or curr_ev.correlation_status in ("corroborates", "contradicts"))
        ):
            # Ignore substring matches representing the same venue
            if prev_ev.location_normalized in curr_ev.location_normalized or curr_ev.location_normalized in prev_ev.location_normalized:
                continue
            add_finding(
                category="conflict",
                severity="medium",
                title=f"Back-to-back location switch ({format_duration(dt_sec)} apart)",
                detail=f"'{prev_ev.location}' ({prev_ev.timestamp_iso[11:16]}) is immediately followed by '{curr_ev.location}' ({curr_ev.timestamp_iso[11:16]}). Verify physical travel distance or separate device usage.",
                timestamp_iso=curr_ev.timestamp_iso,
                event_ids=[prev_ev.event_id, curr_ev.event_id],
                evidence_ids=[prev_ev.evidence_id, curr_ev.evidence_id],
            )

    # 4. Timeline gap detection inside strict claim window
    coverage_percent = 0
    if strict_start and strict_end:
        window_seconds = max(1.0, (strict_end - strict_start).total_seconds())
        strict_events = [
            e for e in ordered if strict_start.timestamp() <= e.timestamp_epoch <= strict_end.timestamp()
        ]
        # Measure gaps: start -> e1 -> ... -> en -> end
        points = [strict_start] + [datetime.fromisoformat(e.timestamp_iso) for e in strict_events] + [strict_end]
        covered_seconds = window_seconds
        threshold_sec = claim.gap_threshold_minutes * 60
        for p1, p2 in zip(points, points[1:]):
            gap_sec = (p2 - p1).total_seconds()
            if gap_sec > threshold_sec:
                covered_seconds -= gap_sec
                gap_obj = {
                    "start_iso": p1.isoformat(),
                    "end_iso": p2.isoformat(),
                    "duration_seconds": int(gap_sec),
                    "duration_label": format_duration(gap_sec),
                }
                gaps.append(gap_obj)
                add_finding(
                    category="gap",
                    severity="low" if len(corroborating) >= 2 else "medium",
                    title=f"Unobserved timeline gap ({format_duration(gap_sec)})",
                    detail=f"No extracted evidence records fall between {p1.strftime('%H:%M')} and {p2.strftime('%H:%M')} within the claimed window.",
                    timestamp_iso=p1.isoformat(),
                )
        coverage_percent = max(0, min(100, int(round((covered_seconds / window_seconds) * 100))))
    elif in_window:
        coverage_percent = 100

    # 5. Clock / timezone offset note
    tz_conversions = [e for e in ordered if "->" in e.timezone_note]
    if tz_conversions:
        add_finding(
            category="clock_note",
            severity="info",
            title=f"Timezone normalization applied to {len(tz_conversions)} event(s)",
            detail=f"Evidence files used mixed timezone indicators. All timestamps were normalized to UTC{claim.timezone_offset} while preserving raw source strings.",
            evidence_ids=[e.evidence_id for e in tz_conversions],
        )

    # 6. Compute verdict & transparent confidence score
    total_w = support_weight + contradiction_weight
    unique_corr_sources = len({e.source_type for e in corroborating})
    unique_contra_sources = len({e.source_type for e in contradicting})

    if not in_window or (support_weight == 0 and contradiction_weight == 0):
        verdict = "INSUFFICIENT_EVIDENCE"
        verdict_label = "Insufficient Evidence"
        confidence_score = 15 if in_window else 0
        executive_summary = (
            "No conclusive corroborating or contradicting artifacts were found inside the specified claim window."
        )
    elif contradiction_weight > 0 and (
        support_weight == 0
        or contradiction_weight >= support_weight * 0.9
        or (negation_hits > 0 and contradiction_weight >= support_weight * 0.5)
    ):
        verdict = "CONTRADICTED"
        verdict_label = "Contradicted by Evidence"
        ratio = contradiction_weight / max(total_w, 0.01)
        confidence_score = min(96, max(55, int(round(50 + ratio * 38 + unique_contra_sources * 6))))
        executive_summary = (
            f"{len(contradicting)} in-window event(s) directly conflict with the claim"
            + (f" (including {negation_hits} negated-assertion violation(s))" if negation_hits else "")
            + (f", outweighing {len(corroborating)} supporting event(s)." if corroborating else ".")
        )
    elif contradiction_weight > 0:
        verdict = "PARTIALLY_SUPPORTED"
        verdict_label = "Mixed / Partially Supported"
        balance = (support_weight - contradiction_weight) / max(total_w, 0.01)
        confidence_score = min(78, max(35, int(round(45 + balance * 25 + len(in_window) * 2))))
        executive_summary = (
            f"{len(corroborating)} event(s) support the claim, but {len(contradicting)} conflicting event(s) "
            f"require investigator review before relying on the statement."
        )
    else:
        # Only supporting signals, check coverage & multi-source strength
        if unique_corr_sources >= 2 and coverage_percent >= 50:
            verdict = "CORROBORATED"
            verdict_label = "Strongly Corroborated"
            confidence_score = min(96, int(round(62 + unique_corr_sources * 9 + coverage_percent * 0.14)))
            executive_summary = (
                f"{len(corroborating)} events across {unique_corr_sources} independent source types "
                f"consistently align with the claim with no unresolved conflicts."
            )
        else:
            verdict = "PARTIALLY_SUPPORTED"
            verdict_label = "Partially Supported"
            confidence_score = min(75, max(35, int(round(40 + unique_corr_sources * 12 + coverage_percent * 0.15))))
            executive_summary = (
                f"Supporting evidence aligns with the claim without conflicts, but "
                f"{'only one independent source type is present' if unique_corr_sources < 2 else f'timeline coverage is {coverage_percent}%'}."
            )

    rationale_lines = [
        f"Evaluated {len(in_window)} of {len(ordered)} total extracted events inside the claim window "
        + (f"({claim.date} {claim.start_time}–{claim.end_time} ±{claim.window_buffer_minutes}m)." if strict_start else "(no time window filter applied)."),
        f"Weighted support score: {support_weight:.2f} ({len(corroborating)} corroborating, {len(partial_events)} partial/self-reported).",
        f"Weighted contradiction score: {contradiction_weight:.2f} ({len(contradicting)} contradicting, {negation_hits} negated-assertion violation(s)).",
        f"Timeline coverage inside claim window: {coverage_percent}% with {len(gaps)} gap(s) > {claim.gap_threshold_minutes}m.",
    ]

    stats = {
        "total_events": len(ordered),
        "in_window_events": len(in_window),
        "corroborating_count": len(corroborating),
        "contradicting_count": len(contradicting),
        "partial_count": len(partial_events),
        "gap_count": len(gaps),
        "unique_corroborating_sources": unique_corr_sources,
        "source_counts": _count_by_source(ordered),
    }

    claim_window = {
        "date": strict_start.strftime("%Y-%m-%d") if strict_start else "",
        "start_iso": strict_start.isoformat() if strict_start else "",
        "end_iso": strict_end.isoformat() if strict_end else "",
        "buffered_start_iso": buf_start.isoformat() if buf_start else "",
        "buffered_end_iso": buf_end.isoformat() if buf_end else "",
        "buffer_minutes": claim.window_buffer_minutes,
        "gap_threshold_minutes": claim.gap_threshold_minutes,
    }

    methodology = {
        "source_weights": SOURCE_RELIABILITY_WEIGHTS,
        "formula": "Verdict compares weighted corroboration (S) against weighted contradiction (C). "
                   "Negated-assertion violations carry a 1.25× penalty; events in the ±buffer zone carry a 0.65× multiplier; "
                   "unanchored self-authored messages carry a 0.50× multiplier.",
        "thresholds": {
            "CORROBORATED": "C = 0, ≥2 independent source types, coverage ≥50%",
            "PARTIALLY_SUPPORTED": "Support outweighs conflict with unresolved caveats, or single source / <50% coverage",
            "CONTRADICTED": "C > 0 and (S = 0, or C ≥ 0.9×S, or negation violation with C ≥ 0.5×S)",
            "INSUFFICIENT_EVIDENCE": "No in-window corroborating or contradicting events",
        },
    }

    return AssessmentResult(
        verdict=verdict,
        verdict_label=verdict_label,
        confidence_score=confidence_score,
        support_weight=support_weight,
        contradiction_weight=contradiction_weight,
        coverage_percent=coverage_percent,
        executive_summary=executive_summary,
        rationale_lines=rationale_lines,
        disclaimer=DISCLAIMER_TEXT,
        stats=stats,
        findings=findings,
        gaps=gaps,
        claim_window=claim_window,
        methodology=methodology,
    )


def _count_by_source(events: List[TimelineEvent]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for ev in events:
        counts[ev.source_type] = counts.get(ev.source_type, 0) + 1
    return counts
