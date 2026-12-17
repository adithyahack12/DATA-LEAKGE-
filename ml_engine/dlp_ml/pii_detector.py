"""Microsoft Presidio PII detector with custom Indian Aadhaar (Verhoeff) and PAN recognizers."""

from dataclasses import dataclass, field
import logging
from typing import Any

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngine, SpacyNlpEngine
import spacy

logger = logging.getLogger(__name__)

# Official Verhoeff multiplication, permutation, and inverse tables for Aadhaar checksum validation.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

HIGH_RISK_ENTITY_TYPES = frozenset(
    {"IN_AADHAAR", "IN_PAN", "CREDIT_CARD", "IBAN_CODE", "US_SSN", "CRYPTO"}
)

ENTITY_WEIGHTS: dict[str, float] = {
    "IN_AADHAAR": 45.0,
    "IN_PAN": 40.0,
    "CREDIT_CARD": 45.0,
    "IBAN_CODE": 35.0,
    "US_SSN": 40.0,
    "IN_IFSC": 20.0,
    "PHONE_NUMBER": 12.0,
    "EMAIL_ADDRESS": 10.0,
    "IP_ADDRESS": 8.0,
    "PERSON": 5.0,
}

DEFAULT_ENTITIES = [
    "IN_AADHAAR",
    "IN_PAN",
    "IN_IFSC",
    "CREDIT_CARD",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "IBAN_CODE",
    "IP_ADDRESS",
    "PERSON",
]


def verhoeff_validate(digits: str) -> bool:
    """Validate a digit string using the Verhoeff checksum algorithm."""
    if not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_compute_check_digit(partial_digits: str) -> str:
    """Compute the Verhoeff check digit for an 11-digit Aadhaar prefix."""
    c = 0
    for idx, ch in enumerate(reversed(partial_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def make_synthetic_aadhaar(prefix_11: str = "23456789012") -> str:
    """Create a synthetic 12-digit Aadhaar-formatted number that passes Verhoeff validation."""
    if len(prefix_11) != 11 or not prefix_11.isdigit() or prefix_11[0] in ("0", "1"):
        raise ValueError("Aadhaar prefix must be 11 digits starting with 2-9.")
    full = prefix_11 + verhoeff_compute_check_digit(prefix_11)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


class AadhaarRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian Aadhaar numbers with Verhoeff validation."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="aadhaar_12_digits",
                regex=r"\b[2-9]\d{3}[-\s]?\d{4}[-\s]?\d{4}\b",
                score=0.85,
            )
        ]
        super().__init__(
            supported_entity="IN_AADHAAR",
            patterns=patterns,
            context=["aadhaar", "aadhar", "uidai", "uid", "enrollment"],
            supported_language="en",
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        cleaned = "".join(ch for ch in pattern_text if ch.isdigit())
        if len(cleaned) != 12 or cleaned[0] in ("0", "1"):
            return False
        return verhoeff_validate(cleaned)


class PanRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian Permanent Account Number (PAN)."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="indian_pan",
                regex=r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b",
                score=0.85,
            )
        ]
        super().__init__(
            supported_entity="IN_PAN",
            patterns=patterns,
            context=["pan", "permanent account", "income tax", "tin", "kyc"],
            supported_language="en",
        )


class IfscRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian bank IFSC codes."""

    def __init__(self) -> None:
        patterns = [
            Pattern(
                name="indian_ifsc",
                regex=r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
                score=0.75,
            )
        ]
        super().__init__(
            supported_entity="IN_IFSC",
            patterns=patterns,
            context=["ifsc", "bank", "branch", "neft", "rtgs", "account"],
            supported_language="en",
        )


def mask_sensitive_value(raw_value: str, entity_type: str) -> str:
    """Mask detected entity values so raw PII is never transmitted upstream."""
    cleaned = raw_value.strip()
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    if entity_type == "IN_AADHAAR":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        return f"XXXX-XXXX-{digits[-4:]}" if len(digits) >= 4 else "XXXX-XXXX-XXXX"
    if entity_type == "IN_PAN":
        return f"{cleaned[:2]}***{cleaned[-2:]}"
    if entity_type == "EMAIL_ADDRESS" and "@" in cleaned:
        local, domain = cleaned.split("@", 1)
        return f"{local[:1]}***@{domain}"
    return f"{'*' * (len(cleaned) - 4)}{cleaned[-4:]}"


@dataclass(frozen=True)
class PiiAnalysisResult:
    """Structured, redacted PII findings returned by PiiDetector."""

    entity_counts: dict[str, int]
    total_entities: int
    high_risk_entities: int
    pii_score: float
    findings: list[dict[str, Any]] = field(default_factory=list)


class _BlankSpacyNlpEngine(SpacyNlpEngine):
    """Offline fallback NLP engine using spacy.blank('en') when en_core_web_sm is absent."""

    def __init__(self) -> None:
        super().__init__(models=[{"lang_code": "en", "model_name": "en_core_web_sm"}])
        self.nlp = {"en": spacy.blank("en")}

    def load(self) -> None:
        self.nlp = {"en": spacy.blank("en")}


def _build_nlp_engine() -> NlpEngine:
    """Build Presidio NLP engine with en_core_web_sm, falling back to blank('en') if needed."""
    try:
        if spacy.util.is_package("en_core_web_sm"):
            engine = SpacyNlpEngine(models=[{"lang_code": "en", "model_name": "en_core_web_sm"}])
            engine.load()
            return engine
    except Exception as exc:
        logger.warning("Failed loading en_core_web_sm; using blank English pipeline: %s", exc)
    fallback = _BlankSpacyNlpEngine()
    fallback.load()
    return fallback


class PiiDetector:
    """Runs Microsoft Presidio plus Indian PII pattern recognizers locally."""

    def __init__(self, score_threshold: float = 0.45) -> None:
        self._score_threshold = score_threshold
        registry = RecognizerRegistry(supported_languages=["en"])
        registry.load_predefined_recognizers(languages=["en"])
        registry.add_recognizer(AadhaarRecognizer())
        registry.add_recognizer(PanRecognizer())
        registry.add_recognizer(IfscRecognizer())

        self._engine = AnalyzerEngine(
            registry=registry,
            nlp_engine=_build_nlp_engine(),
            supported_languages=["en"],
        )

    def analyze(self, text: str, max_findings: int = 25) -> PiiAnalysisResult:
        """Analyze text for PII and return counts, score, and masked findings only."""
        if not text or not text.strip():
            return PiiAnalysisResult(
                entity_counts={},
                total_entities=0,
                high_risk_entities=0,
                pii_score=0.0,
                findings=[],
            )

        results = self._engine.analyze(
            text=text,
            entities=DEFAULT_ENTITIES,
            language="en",
            score_threshold=self._score_threshold,
        )

        entity_counts: dict[str, int] = {}
        findings: list[dict[str, Any]] = []
        high_risk_count = 0
        raw_points = 0.0

        for res in sorted(results, key=lambda item: item.start):
            etype = res.entity_type
            entity_counts[etype] = entity_counts.get(etype, 0) + 1
            if etype in HIGH_RISK_ENTITY_TYPES:
                high_risk_count += 1
            raw_points += ENTITY_WEIGHTS.get(etype, 10.0) * float(res.score)
            if len(findings) < max_findings:
                snippet = text[res.start : res.end]
                findings.append(
                    {
                        "entity_type": etype,
                        "score": round(float(res.score), 3),
                        "masked_value": mask_sensitive_value(snippet, etype),
                        "start": int(res.start),
                        "end": int(res.end),
                    }
                )

        # Saturate smoothly at 100 so multiple high-risk PII entities reach near-max score.
        pii_score = min(100.0, round(raw_points, 2))
        return PiiAnalysisResult(
            entity_counts=entity_counts,
            total_entities=sum(entity_counts.values()),
            high_risk_entities=high_risk_count,
            pii_score=pii_score,
            findings=findings,
        )
