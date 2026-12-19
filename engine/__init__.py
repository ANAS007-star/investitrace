"""InvestiTrace digital-forensics evidence-correlation engine."""

from .models import (
    AssessmentResult,
    Claim,
    EvidenceFile,
    Finding,
    TimelineEvent,
)
from .hashing import compute_sha256, verify_integrity
from .parsers import parse_evidence_bytes, detect_evidence_type
from .correlator import assess_claim, parse_claim_text
from .ai_assistant import (
    AIConfig,
    ai_extract_unstructured_evidence,
    ai_parse_claim,
    answer_question,
    generate_case_brief,
    verify_citations,
)

__all__ = [
    "AIConfig",
    "AssessmentResult",
    "Claim",
    "EvidenceFile",
    "Finding",
    "TimelineEvent",
    "ai_extract_unstructured_evidence",
    "ai_parse_claim",
    "answer_question",
    "assess_claim",
    "compute_sha256",
    "detect_evidence_type",
    "generate_case_brief",
    "parse_claim_text",
    "parse_evidence_bytes",
    "verify_citations",
    "verify_integrity",
]
