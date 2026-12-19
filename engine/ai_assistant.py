"""Grounded AI Investigator Layer for InvestiTrace (pure Python stdlib).

Supports:
  1. Google Gemini REST API  (provider="gemini", env GEMINI_API_KEY)
  2. OpenAI / OpenAI-compatible REST API (provider="openai", env OPENAI_API_KEY, supports Groq/OpenRouter/Ollama)
  3. Local Grounded Fallback Mode (provider="local") — deterministic structured synthesis
     when no API key is configured or if the network is unavailable during a demo.

All AI outputs are grounded strictly in the case's extracted timeline, findings, and
evidence IDs, and pass through a citation-verification check so judges can see which
referenced EV-xxx IDs are confirmed in the vault.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from .correlator import parse_claim_text
from .models import TimelineEvent
from .normalizer import format_duration, normalize_location, parse_timestamp


@dataclass
class AIConfig:
    """In-memory AI provider configuration (never persisted to disk or exported)."""

    provider: str = "auto"        # auto | gemini | openai | local
    api_key: str = ""
    model: str = ""
    base_url: str = ""            # Optional override for OpenAI-compatible endpoints (e.g. Ollama)

    def resolved_provider(self) -> str:
        p = (self.provider or "auto").strip().lower()
        if p == "local":
            return "local"
        if p == "gemini":
            return "gemini" if self.effective_api_key("gemini") else "local"
        if p == "openai":
            if self.effective_api_key("openai") or self._is_local_base_url():
                return "openai"
            return "local"
        # auto: prefer explicit key, then environment variables, then local fallback
        if self.api_key:
            return "openai" if self.base_url else ("gemini" if self.api_key.startswith("AIza") else "openai")
        if os.environ.get("GEMINI_API_KEY"):
            return "gemini"
        if os.environ.get("OPENAI_API_KEY"):
            return "openai"
        return "local"

    def _is_local_base_url(self) -> bool:
        b = (self.base_url or "").lower()
        return "127.0.0.1" in b or "localhost" in b

    def effective_api_key(self, target_provider: Optional[str] = None) -> str:
        if self.api_key:
            return self.api_key.strip()
        tp = target_provider or self.resolved_provider()
        if tp == "gemini":
            return os.environ.get("GEMINI_API_KEY", "").strip()
        if tp == "openai":
            return os.environ.get("OPENAI_API_KEY", "").strip()
        return ""

    def effective_model(self, target_provider: Optional[str] = None) -> str:
        if self.model.strip():
            return self.model.strip()
        tp = target_provider or self.resolved_provider()
        if tp == "gemini":
            return os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
        if tp == "openai":
            return os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip()
        return "investitrace-local-grounded-v1"

    def effective_base_url(self) -> str:
        return (self.base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")

    def public_status(self) -> Dict[str, Any]:
        resolved = self.resolved_provider()
        key_present = bool(self.effective_api_key(resolved)) or (resolved == "openai" and self._is_local_base_url())
        return {
            "configured_provider": self.provider,
            "active_provider": resolved,
            "model": self.effective_model(resolved),
            "base_url": self.effective_base_url() if resolved == "openai" else "",
            "has_api_key": key_present,
            "is_live_llm": resolved in ("gemini", "openai"),
            "label": (
                f"Live LLM · Gemini ({self.effective_model('gemini')})"
                if resolved == "gemini"
                else f"Live LLM · OpenAI-compatible ({self.effective_model('openai')})"
                if resolved == "openai"
                else "Local Grounded AI Mode (No API key needed)"
            ),
        }


# ---------------------------------------------------------------------------
# Pure-Python HTTP LLM callers
# ---------------------------------------------------------------------------

def _http_post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int = 35) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"LLM API HTTP {exc.code}: {err_body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"LLM API unreachable: {exc.reason}") from exc


def _call_llm(config: AIConfig, system_prompt: str, user_prompt: str, json_mode: bool = False) -> Tuple[str, str]:
    """Send prompt to active LLM provider. Returns (response_text, mode_label)."""
    provider = config.resolved_provider()
    model = config.effective_model(provider)
    api_key = config.effective_api_key(provider)

    if provider == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        gen_cfg: Dict[str, Any] = {"temperature": 0.2}
        if json_mode:
            gen_cfg["responseMimeType"] = "application/json"
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_cfg,
        }
        res = _http_post_json(url, payload, headers={})
        candidates = res.get("candidates") or []
        if not candidates:
            raise RuntimeError("Gemini returned no candidates.")
        parts = candidates[0].get("content", {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts).strip()
        if not text:
            raise RuntimeError("Gemini returned an empty response.")
        return text, f"gemini:{model}"

    if provider == "openai":
        url = f"{config.effective_base_url()}/chat/completions"
        headers: Dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        res = _http_post_json(url, payload, headers=headers)
        choices = res.get("choices") or []
        if not choices:
            raise RuntimeError("OpenAI-compatible endpoint returned no choices.")
        text = str(choices[0].get("message", {}).get("content", "")).strip()
        if not text:
            raise RuntimeError("LLM returned an empty message.")
        return text, f"openai:{model}"

    raise RuntimeError("No live LLM configured.")


def _extract_json_block(text: str) -> Dict[str, Any]:
    """Parse JSON directly or strip Markdown code fences."""
    cleaned = text.strip()
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
    if m:
        cleaned = m.group(1).strip()
    return json.loads(cleaned)


def _build_case_context(snapshot: Dict[str, Any]) -> str:
    """Serialize compact, verified case facts for LLM grounding."""
    c = snapshot.get("case", {})
    claim = snapshot.get("claim", {})
    assess = snapshot.get("assessment", {})
    ev_lines = [
        f"- {e['evidence_id']} | {e['filename']} ({e['source_type']}) | events={e['event_count']} | sha256={e['sha256'][:12]}... | integrity={'OK' if e.get('integrity_ok') else 'MISMATCH'}"
        for e in snapshot.get("evidence", [])
    ]
    tl_lines = [
        f"- {t['event_id']} | {t['timestamp_iso']} (raw: {t['raw_timestamp']}) | {t['evidence_id']} ({t['source_type']}) | status={t['correlation_status']} | loc={t.get('location') or 'n/a'} | gps=({t['latitude']},{t['longitude']}) | {t['summary']}"
        for t in snapshot.get("timeline", [])
    ]
    f_lines = [
        f"- {f['finding_id']} [{f['severity'].upper()} / {f['category']}] {f['title']}: {f['detail']} (evidence: {', '.join(f.get('evidence_ids') or [])})"
        for f in assess.get("findings", [])
    ]
    return (
        f"CASE: {c.get('case_id')} — {c.get('title')}\n"
        f"CLAIM STATEMENT: {claim.get('statement')}\n"
        f"CLAIM PARAMETERS: date={claim.get('date')}, window={claim.get('start_time')}-{claim.get('end_time')} UTC{claim.get('timezone_offset')} (±{claim.get('window_buffer_minutes')}m), location={claim.get('location')}, negated={claim.get('negated_terms')}, subject={claim.get('subject')}\n"
        f"DETERMINISTIC VERDICT: {assess.get('verdict')} ({assess.get('verdict_label')}) | score={assess.get('confidence_score')}/100 | support_w={assess.get('support_weight')} | contra_w={assess.get('contradiction_weight')} | coverage={assess.get('coverage_percent')}%\n"
        f"EVIDENCE MANIFEST:\n" + ("\n".join(ev_lines) or "(none)") + "\n\n"
        f"TIMELINE EVENTS:\n" + ("\n".join(tl_lines) or "(none)") + "\n\n"
        f"RULE-BASED FINDINGS:\n" + ("\n".join(f_lines) or "(none)")
    )


def verify_citations(text: str, snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Audit EV-xxx and EV-xxx-Eyy citations inside an AI response against the real vault."""
    valid_ev: Set[str] = {e["evidence_id"] for e in snapshot.get("evidence", [])}
    valid_events: Set[str] = {t["event_id"] for t in snapshot.get("timeline", [])}
    cited_ev = sorted(set(re.findall(r"\bEV-\d{3}\b", text)))
    cited_events = sorted(set(re.findall(r"\bEV-\d{3}-E\d{2}\b", text)))
    verified_ev = [x for x in cited_ev if x in valid_ev]
    unknown_ev = [x for x in cited_ev if x not in valid_ev]
    verified_events = [x for x in cited_events if x in valid_events]
    unknown_events = [x for x in cited_events if x not in valid_events]
    return {
        "cited_evidence_ids": verified_ev,
        "unknown_evidence_ids": unknown_ev,
        "cited_event_ids": verified_events,
        "unknown_event_ids": unknown_events,
        "all_verified": len(unknown_ev) == 0 and len(unknown_events) == 0,
    }


# ---------------------------------------------------------------------------
# Feature 1: AI Executive Case Brief
# ---------------------------------------------------------------------------

def _local_case_brief(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic, citation-grounded forensic case brief when no live LLM key is set."""
    c = snapshot.get("case", {})
    claim = snapshot.get("claim", {})
    assess = snapshot.get("assessment", {})
    timeline = snapshot.get("timeline", [])
    evidence = snapshot.get("evidence", [])
    findings = assess.get("findings", [])

    corr = [t for t in timeline if t["correlation_status"] == "corroborates"]
    contra = [t for t in timeline if t["correlation_status"] == "contradicts"]
    partials = [t for t in timeline if t["correlation_status"] == "partial"]
    tz_shifted = [t for t in timeline if "->" in t.get("timezone_note", "")]
    gps_events = [t for t in timeline if t.get("latitude") is not None and t.get("longitude") is not None]

    # Executive Summary
    if not evidence:
        exec_sum = "No evidence files have been ingested into this case yet. Upload messages, Wi-Fi logs, receipts, or photo records to generate an AI-assisted forensic brief."
    else:
        src_types = sorted({e["source_type"] for e in evidence})
        exec_sum = (
            f"Across {len(evidence)} ingested evidence artifact(s) ({', '.join(src_types)}) yielding {len(timeline)} normalized events, "
            f"InvestiTrace assesses the claim for {claim.get('subject') or 'the subject'} as **{assess.get('verdict_label')}** "
            f"({assess.get('confidence_score')}/100). {assess.get('executive_summary')}"
        )

    # Corroborations
    corr_points = [
        f"[{t['evidence_id']}] {t['timestamp_iso'][11:19]} — {t['summary']} ({t['correlation_reason']})."
        for t in corr[:5]
    ]
    if partials:
        corr_points.append(
            f"Note: {len(partials)} partial/self-reported record(s) (e.g., [{partials[0]['evidence_id']}] at {partials[0]['timestamp_iso'][11:16]}) reference the claim but carry lower independent reliability."
        )
    if not corr_points:
        corr_points = ["No independent in-window records directly corroborate the claimed location or timeframe."]

    # Contradictions
    contra_points = [
        f"[{t['evidence_id']}] {t['timestamp_iso'][11:19]} — {t['summary']} ({t['correlation_reason']})."
        for t in contra[:5]
    ]
    if not contra_points:
        contra_points = ["No direct location conflicts or negated-assertion violations were detected inside the claim window."]

    # Alternative Hypotheses (crucial forensic objectivity!)
    alt_hypotheses = []
    if contra:
        alt_hypotheses.append(
            "Device / credential sharing: Wi-Fi or camera records tie a specific device (MAC/model) to a location, not necessarily the named individual — verify physical custody of the device."
        )
        alt_hypotheses.append(
            "Clock skew or timezone misconfiguration: Verify NTP sync on source devices; "
            + (f"{len(tz_shifted)} event(s) required UTC-to-local conversion." if tz_shifted else "all timestamps currently share assumed local time.")
        )
    if gps_events:
        alt_hypotheses.append(
            "GPS drift / indoors positioning error or EXIF metadata editing: Cross-check raw image hash and carrier cell-tower logs against embedded photo coordinates."
        )
    if not alt_hypotheses:
        alt_hypotheses.append(
            "Absence of conflict is not absolute proof of presence: Consider whether secondary devices or unlogged transit occurred during any unobserved gaps."
        )

    # Recommended Next Steps
    next_steps = []
    if contra:
        next_steps.append("Pull physical badge-access logs, CCTV timestamps, or cell-site location records covering the conflicting window to independently confirm device possession.")
        if any(t["source_type"] == "wifi" for t in contra):
            next_steps.append("Verify the DHCP lease table and MAC randomization settings on the conflicting Wi-Fi access point.")
        if any(t["source_type"] == "photo" for t in contra):
            next_steps.append("Inspect the original JPEG binary for editing software tags and acquire the camera roll hash straight from the source device.")
    else:
        next_steps.append("Obtain independent third-party records (CCTV, card processor settlement log, or building access log) to raise confidence beyond prototype triage.")
    gap_findings = [f for f in findings if f["category"] == "gap"]
    if gap_findings:
        next_steps.append(f"Investigate {len(gap_findings)} unobserved timeline gap(s) exceeding {claim.get('gap_threshold_minutes', 30)} minutes inside the claimed window.")
    next_steps.append(f"Preserve all {len(evidence)} raw file(s) with recorded SHA-256 digests in read-only archival storage for formal chain of custody.")

    return {
        "executive_summary": exec_sum,
        "key_corroborations": corr_points,
        "key_contradictions": contra_points,
        "alternative_hypotheses": alt_hypotheses,
        "recommended_next_steps": next_steps,
        "case_id": c.get("case_id", ""),
    }


def generate_case_brief(snapshot: Dict[str, Any], config: AIConfig) -> Dict[str, Any]:
    """Generate a structured, citation-grounded AI Executive Case Brief."""
    mode = "local"
    fallback_note = ""
    brief: Dict[str, Any]

    if config.resolved_provider() != "local":
        sys_prompt = (
            "You are a senior digital-forensics analyst assisting an investigator inside InvestiTrace. "
            "Use ONLY the provided case facts. Never fabricate timestamps, locations, or Evidence IDs. "
            "Cite exact Evidence IDs in square brackets like [EV-002]. Maintain strict forensic objectivity: "
            "distinguish device presence from human presence, highlight alternative hypotheses, and never state guilt. "
            "Return valid JSON with keys: executive_summary (string), key_corroborations (list of strings), "
            "key_contradictions (list of strings), alternative_hypotheses (list of strings), "
            "recommended_next_steps (list of strings)."
        )
        user_prompt = _build_case_context(snapshot)
        try:
            raw, mode = _call_llm(config, sys_prompt, user_prompt, json_mode=True)
            parsed = _extract_json_block(raw)
            brief = {
                "executive_summary": str(parsed.get("executive_summary", "")).strip(),
                "key_corroborations": [str(x) for x in (parsed.get("key_corroborations") or [])],
                "key_contradictions": [str(x) for x in (parsed.get("key_contradictions") or [])],
                "alternative_hypotheses": [str(x) for x in (parsed.get("alternative_hypotheses") or [])],
                "recommended_next_steps": [str(x) for x in (parsed.get("recommended_next_steps") or [])],
            }
        except Exception as exc:
            brief = _local_case_brief(snapshot)
            fallback_note = f"Live LLM unavailable ({exc}); generated using Local Grounded AI Mode."
    else:
        brief = _local_case_brief(snapshot)

    combined_text = json.dumps(brief)
    citations = verify_citations(combined_text, snapshot)
    return {
        "brief": brief,
        "mode": mode,
        "is_live_llm": mode != "local",
        "fallback_note": fallback_note,
        "citations": citations,
        "disclaimer": "AI-assisted analytical brief generated solely from extracted case records. Verify every cited artifact before formal reporting.",
    }


# ---------------------------------------------------------------------------
# Feature 2: Grounded "Ask the Evidence" Q&A Chat
# ---------------------------------------------------------------------------

def _local_answer_question(question: str, snapshot: Dict[str, Any]) -> str:
    q = (question or "").strip()
    ql = q.lower()
    timeline = snapshot.get("timeline", [])
    evidence = snapshot.get("evidence", [])
    assess = snapshot.get("assessment", {})
    claim = snapshot.get("claim", {})

    if not timeline:
        return "There are no extracted timeline events in the active case yet. Please ingest evidence files in the Evidence Vault first."

    # Time range question: e.g. "between 09:45 and 10:15" or "09:45-10:15"
    m_range = re.search(r"(\d{1,2}:\d{2})\s*(?:to|and|-|–|until)\s*(\d{1,2}:\d{2})", ql)
    if m_range:
        t1, t2 = m_range.group(1).zfill(5), m_range.group(2).zfill(5)
        hits = [t for t in timeline if t1 <= t["timestamp_iso"][11:16] <= t2]
        if not hits:
            return f"No extracted events fall between **{t1}** and **{t2}**. This interval may represent an unobserved timeline gap."
        lines = [f"Found **{len(hits)} event(s)** between **{t1}** and **{t2}**:"]
        for t in hits:
            lines.append(
                f"- **{t['timestamp_iso'][11:19]}** [{t['evidence_id']} · {t['source_type']}] — {t['summary']} *(status: {t['correlation_status']})*"
            )
        return "\n".join(lines)

    # Contradiction / conflict / false / prove questions
    if any(k in ql for k in ("contradict", "conflict", "false", "disprove", "lie", "wrong", "against", "violat", "suspicious")):
        contra = [t for t in timeline if t["correlation_status"] == "contradicts"]
        if not contra:
            return (
                f"No contradicting records were detected in this case (**{assess.get('verdict_label')}**, "
                f"contradiction weight `0.00`)."
            )
        lines = [f"**{len(contra)} event(s)** directly contradict the claim:"]
        for t in contra:
            lines.append(
                f"- **{t['timestamp_iso'][11:19]}** [{t['evidence_id']} · {t['source_file']}] — {t['summary']}. *Reason: {t['correlation_reason']}*"
            )
        return "\n".join(lines)

    # Corroboration / support / confirm / alibi questions
    if any(k in ql for k in ("corroborat", "support", "confirm", "align", "alibi", "agree", "match")):
        corr = [t for t in timeline if t["correlation_status"] == "corroborates"]
        partials = [t for t in timeline if t["correlation_status"] == "partial"]
        lines = [f"**{len(corr)} event(s)** independently corroborate the claim (and {len(partials)} partial/self-reported record(s)):"]
        for t in (corr + partials)[:8]:
            lines.append(
                f"- **{t['timestamp_iso'][11:19]}** [{t['evidence_id']} · {t['source_type']}] — {t['summary']} *({t['correlation_status']})*"
            )
        return "\n".join(lines)

    # Clock / timezone / drift / skew questions
    if any(k in ql for k in ("clock", "timezone", "time zone", "utc", "offset", "drift", "skew", "tz")):
        converted = [t for t in timeline if "->" in t.get("timezone_note", "")]
        if not converted:
            return f"All {len(timeline)} events were parsed in the assumed display timezone `UTC{claim.get('timezone_offset')}` with no explicit cross-timezone conversions. You should still verify source device NTP synchronization."
        files = sorted({f"{t['evidence_id']} ({t['source_file']})" for t in converted})
        return (
            f"**{len(converted)} event(s)** from {', '.join(files)} used a different timezone indicator and were normalized to `UTC{claim.get('timezone_offset')}`.\n"
            f"Raw timestamps are preserved in the Unified Timeline so investigators can verify whether conversion or clock skew accounts for any discrepancy."
        )

    # Gap / missing / silence questions
    if any(k in ql for k in ("gap", "missing", "unobserved", "silent", "blind spot", "coverage")):
        gaps = assess.get("gaps", [])
        if not gaps:
            return f"Timeline coverage inside the claim window is **{assess.get('coverage_percent')}%** with no unobserved gaps exceeding {claim.get('gap_threshold_minutes', 30)} minutes."
        lines = [f"Timeline coverage is **{assess.get('coverage_percent')}%** with **{len(gaps)} unobserved gap(s)**:"]
        for g in gaps:
            lines.append(f"- **{g['start_iso'][11:16]} → {g['end_iso'][11:16]}** ({g['duration_label']} with no extracted records)")
        return "\n".join(lines)

    # Integrity / hash / tamper questions
    if any(k in ql for k in ("hash", "sha", "integrity", "tamper", "custody", "manifest")):
        ok = sum(1 for e in evidence if e.get("integrity_ok"))
        lines = [f"Chain-of-custody status: **{ok}/{len(evidence)}** SHA-256 digests verified intact."]
        for e in evidence:
            lines.append(f"- [{e['evidence_id']}] `{e['filename']}` — `{e['sha256'][:16]}…` ({'OK' if e.get('integrity_ok') else 'MISMATCH'})")
        return "\n".join(lines)

    # Summary / supervisor / verdict / handoff questions
    if any(k in ql for k in ("summar", "brief", "supervisor", "verdict", "overall", "handoff", "overview")):
        return (
            f"**Case {snapshot['case']['case_id']} — {assess.get('verdict_label')} ({assess.get('confidence_score')}/100)**\n"
            f"{assess.get('executive_summary')}\n\n"
            + "\n".join(f"- {line}" for line in assess.get("rationale_lines", []))
        )

    # Keyword search across events
    stop = {"what", "when", "where", "which", "does", "show", "tell", "about", "from", "with", "that", "this", "have", "were", "there", "could", "explain", "into", "the", "and", "for", "are", "was", "did"}
    tokens = [w for w in re.findall(r"[a-z0-9\-]+", ql) if len(w) >= 3 and w not in stop]
    scored: List[Tuple[int, Dict[str, Any]]] = []
    for t in timeline:
        blob = f"{t['summary']} {t['location']} {t['actor']} {t['device']} {t['source_file']} {t['evidence_id']} {t['source_type']}".lower()
        hits = sum(1 for tok in tokens if tok in blob)
        if hits:
            scored.append((hits, t))
    if scored:
        scored.sort(key=lambda x: (-x[0], x[1]["timestamp_epoch"]))
        top = [x[1] for x in scored[:6]]
        lines = [f"Found **{len(scored)} matching event(s)** related to your question:"]
        for t in top:
            lines.append(
                f"- **{t['timestamp_iso'][11:19]}** [{t['evidence_id']} · {t['source_type']}] — {t['summary']} *(status: {t['correlation_status']})*"
            )
        return "\n".join(lines)

    return (
        f"Current assessment for **{snapshot['case']['case_id']}** is **{assess.get('verdict_label')} ({assess.get('confidence_score')}/100)** "
        f"across {len(evidence)} file(s) and {len(timeline)} event(s). Try asking about a time window (e.g., *'between 09:45 and 10:15'*), "
        f"*'contradictions'*, *'corroborations'*, *'timezone drift'*, *'gaps'*, or a specific keyword like *'Wi-Fi'*, *'photo'*, or *'receipt'*."
    )


def answer_question(
    question: str,
    snapshot: Dict[str, Any],
    history: List[Dict[str, str]],
    config: AIConfig,
) -> Dict[str, Any]:
    """Answer an investigator question strictly grounded in active case evidence."""
    mode = "local"
    fallback_note = ""

    if config.resolved_provider() != "local":
        sys_prompt = (
            "You are InvestiTrace AI, a digital-forensics evidence-correlation assistant. "
            "Answer ONLY from the provided verified case context. Cite Evidence IDs like [EV-002] and timestamps. "
            "Be concise, objective, and clear about uncertainty (e.g., device vs person, possible clock skew). "
            "If the evidence does not answer the question, state that plainly."
        )
        hist_text = ""
        for msg in (history or [])[-6:]:
            role = msg.get("role", "user").upper()
            hist_text += f"{role}: {msg.get('content', '')}\n"
        user_prompt = (
            f"{_build_case_context(snapshot)}\n\n"
            + (f"RECENT CONVERSATION:\n{hist_text}\n" if hist_text else "")
            + f"INVESTIGATOR QUESTION: {question}"
        )
        try:
            answer, mode = _call_llm(config, sys_prompt, user_prompt, json_mode=False)
        except Exception as exc:
            answer = _local_answer_question(question, snapshot)
            fallback_note = f"Live LLM unavailable ({exc}); answered using Local Grounded AI Mode."
    else:
        answer = _local_answer_question(question, snapshot)

    return {
        "answer": answer,
        "mode": mode,
        "is_live_llm": mode != "local",
        "fallback_note": fallback_note,
        "citations": verify_citations(answer, snapshot),
    }


# ---------------------------------------------------------------------------
# Feature 3: AI Smart Claim Extraction
# ---------------------------------------------------------------------------

def ai_parse_claim(statement: str, timezone_offset: str, config: AIConfig) -> Dict[str, Any]:
    """Extract structured claim parameters using LLM if available, otherwise regex fallback."""
    mode = "local"
    fallback_note = ""
    parsed: Dict[str, Any]

    if config.resolved_provider() != "local":
        sys_prompt = (
            "Extract structured investigation claim parameters from the witness/subject statement. "
            "Return valid JSON ONLY with keys: date (YYYY-MM-DD or ''), start_time (HH:MM 24h or ''), "
            "end_time (HH:MM 24h or ''), location (string), location_aliases (array of strings), "
            "negated_terms (array of lowercase phrases the claim denies visiting/doing/connecting to), "
            "keywords (array of relevant nouns), subject (string or '')."
        )
        try:
            raw, mode = _call_llm(config, sys_prompt, statement, json_mode=True)
            obj = _extract_json_block(raw)
            parsed = {
                "statement": statement.strip(),
                "date": str(obj.get("date", "")).strip(),
                "start_time": str(obj.get("start_time", "")).strip(),
                "end_time": str(obj.get("end_time", "")).strip(),
                "location": str(obj.get("location", "")).strip(),
                "location_aliases": [str(x).strip() for x in (obj.get("location_aliases") or []) if str(x).strip()],
                "negated_terms": [str(x).strip().lower() for x in (obj.get("negated_terms") or []) if str(x).strip()],
                "keywords": [str(x).strip().lower() for x in (obj.get("keywords") or []) if str(x).strip()],
                "subject": str(obj.get("subject", "")).strip(),
                "timezone_offset": timezone_offset,
            }
        except Exception as exc:
            parsed = parse_claim_text(statement, timezone_offset=timezone_offset)
            fallback_note = f"Live LLM unavailable ({exc}); used Local Regex Extractor."
    else:
        parsed = parse_claim_text(statement, timezone_offset=timezone_offset)

    return {"parsed": parsed, "mode": mode, "is_live_llm": mode != "local", "fallback_note": fallback_note}


# ---------------------------------------------------------------------------
# Feature 4: AI Unstructured Evidence Extractor
# ---------------------------------------------------------------------------

def ai_extract_unstructured_evidence(
    raw_text: str,
    default_date: str,
    timezone_offset: str,
    config: AIConfig,
) -> Dict[str, Any]:
    """Convert messy natural-language text (emails, notes, transcripts) into structured JSON events."""
    mode = "local"
    fallback_note = ""
    records: List[Dict[str, Any]] = []

    if config.resolved_provider() != "local":
        sys_prompt = (
            "You are a digital-forensics parsing assistant. Extract EVERY concrete timestamped event "
            "from the messy evidence text below. Return valid JSON ONLY with key 'events' containing an array "
            "of objects with keys: timestamp (ISO-8601 string, use default_date if only a time is stated), "
            "source_type (one of: message, wifi, receipt, photo, log), summary (concise factual description), "
            "actor (string), location (string), device (string), amount (string or null). "
            "Do not invent events not present in the text."
        )
        user_prompt = f"DEFAULT_DATE: {default_date}\nTIMEZONE_OFFSET: {timezone_offset}\n\nRAW TEXT:\n{raw_text}"
        try:
            raw, mode = _call_llm(config, sys_prompt, user_prompt, json_mode=True)
            obj = _extract_json_block(raw)
            for item in (obj.get("events") or []):
                if isinstance(item, dict) and item.get("timestamp"):
                    records.append(item)
        except Exception as exc:
            fallback_note = f"Live LLM unavailable ({exc}); used Local Heuristic Extractor."

    if not records:
        # Local heuristic extraction for messy prose with time mentions
        date_match = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", raw_text)
        base_date = date_match.group(1) if date_match else (default_date or "2026-11-14")
        # Split into sentences/lines
        chunks = [c.strip() for c in re.split(r"[\n;]+|(?<=[.!?])\s+", raw_text) if c.strip()]
        for ch in chunks:
            m_full = re.search(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?", ch)
            m_time = re.search(r"\b(\d{1,2}:\d{2}(?:\s*[ap]\.?m\.?)?)\b", ch, re.IGNORECASE)
            if not m_full and not m_time:
                continue
            if m_full:
                ts = m_full.group(0)
            else:
                raw_t = m_time.group(1).lower().replace(".", "").strip()
                mt = re.match(r"^(\d{1,2}):(\d{2})\s*(am|pm)?$", raw_t)
                if not mt:
                    continue
                h, mn, mer = int(mt.group(1)), int(mt.group(2)), mt.group(3)
                if mer == "pm" and h < 12:
                    h += 12
                elif mer == "am" and h == 12:
                    h = 0
                ts = f"{base_date}T{h:02d}:{mn:02d}:00{timezone_offset}"

            low = ch.lower()
            src_type = (
                "wifi" if any(k in low for k in ("wifi", "wi-fi", "ssid", "router", "connected"))
                else "receipt" if any(k in low for k in ("paid", "bought", "receipt", "$", "₹", "total"))
                else "photo" if any(k in low for k in ("photo", "picture", "camera", "selfie", "exif"))
                else "message" if any(k in low for k in ("texted", "messaged", "said", "wrote", "chat", "sms"))
                else "log"
            )
            m_loc = re.search(r"\b(?:at|in|near|to)\s+(?:the\s+)?([A-Z][A-Za-z0-9 '&\-]{2,36}?)(?=\s*(?:[.,;]|and\b|for\b|with\b|on\b|at\b|$))", ch)
            loc = m_loc.group(1).strip() if m_loc else ""
            records.append({
                "timestamp": ts,
                "source_type": src_type,
                "summary": ch[:220],
                "actor": "",
                "location": loc,
                "device": "",
                "amount": None,
            })

    return {
        "events": records,
        "mode": mode,
        "is_live_llm": mode != "local",
        "fallback_note": fallback_note,
    }
