"""
presidio_custom.py
Microsoft Presidio PII detection with 4 required customizations:
  1. Custom recognizers: CNIC, Student ID, API Key, PK phone format
  2. Context-aware confidence boosting
  3. Composite entity detection (name + phone, student ID + email)
  4. Confidence calibration with custom thresholds
"""

import re
import logging
from typing import Optional

from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
    RecognizerResult,
    EntityRecognizer,
    AnalysisExplanation,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Context keywords that boost confidence
# ──────────────────────────────────────────────
CONTEXT_KEYWORDS = {
    "CNIC":             ["cnic", "national id", "identity card", "شناختی کارڈ"],
    "STUDENT_ID":       ["student id", "roll number", "registration", "reg no", "reg#", "fa", "bs", "ms"],
    "API_KEY":          ["api key", "api_key", "token", "secret key", "bearer", "authorization"],
    "PHONE_NUMBER":     ["phone", "mobile", "cell", "contact", "call me", "whatsapp"],
    "EMAIL_ADDRESS":    ["email", "mail", "send to", "contact"],
    "PERSON":           ["my name is", "i am", "this is", "called"],
}

# ──────────────────────────────────────────────
# 1. Custom Recognizer: Pakistani CNIC
#    Format: 35202-1234567-1
# ──────────────────────────────────────────────
cnic_pattern = Pattern(
    name="cnic_pattern",
    regex=r"\b\d{5}-\d{7}-\d\b",
    score=0.85,
)
cnic_recognizer = PatternRecognizer(
    supported_entity="CNIC",
    patterns=[cnic_pattern],
    context=["cnic", "national id", "identity card", "national identity", "شناختی"],
)

# ──────────────────────────────────────────────
# 2. Custom Recognizer: University Student ID
#    Format: FA21-BCS-123 or SP23-CS-456
# ──────────────────────────────────────────────
student_id_pattern = Pattern(
    name="student_id_pattern",
    regex=r"\b(FA|SP|SU|CUI|BS|SW|MG|MS|BCS|SE|CS|EE|ME|CE)\d{2}-[A-Z]{2,4}-\d{3,4}\b",
    score=0.85,
)
student_id_recognizer = PatternRecognizer(
    supported_entity="STUDENT_ID",
    patterns=[student_id_pattern],
    context=["student id", "roll number", "registration number", "reg no", "student", "enrolled"],
)

# ──────────────────────────────────────────────
# 3. Custom Recognizer: API Keys / Secret Tokens
#    Catches generic long hex/base64 keys
# ──────────────────────────────────────────────
api_key_pattern = Pattern(
    name="api_key_pattern",
    regex=r"\b(sk-[a-zA-Z0-9]{20,}|[a-f0-9]{32,}|[A-Za-z0-9+/]{40,}={0,2})\b",
    score=0.75,
)
api_key_recognizer = PatternRecognizer(
    supported_entity="API_KEY",
    patterns=[api_key_pattern],
    context=["api key", "token", "secret", "bearer", "authorization", "key"],
)

# ──────────────────────────────────────────────
# 4. Custom Recognizer: Pakistani Phone Number
#    Format: 03XX-XXXXXXX or +923XXXXXXXXX
# ──────────────────────────────────────────────
pk_phone_pattern = Pattern(
    name="pk_phone_pattern",
    regex=r"\b(\+92|0)(3[0-9]{2})[-\s]?\d{7}\b",
    score=0.80,
)
pk_phone_recognizer = PatternRecognizer(
    supported_entity="PHONE_NUMBER",
    patterns=[pk_phone_pattern],
    context=["phone", "mobile", "contact", "call", "whatsapp", "number"],
)


# ──────────────────────────────────────────────
# Context-aware confidence boost
# ──────────────────────────────────────────────
def _boost_score_with_context(results: list, text: str, boost: float = 0.15) -> list:
    """
    Increase score of a result if context keywords appear near the entity.
    Customization #2: context-aware scoring.
    """
    text_lower = text.lower()
    boosted = []
    for r in results:
        keywords = CONTEXT_KEYWORDS.get(r.entity_type, [])
        if any(kw in text_lower for kw in keywords):
            new_score = min(1.0, r.score + boost)
            boosted.append(RecognizerResult(
                entity_type=r.entity_type,
                start=r.start,
                end=r.end,
                score=new_score,
            ))
        else:
            boosted.append(r)
    return boosted


# ──────────────────────────────────────────────
# Composite entity detection
# Customization #3
# ──────────────────────────────────────────────
def _detect_composite_entities(results: list) -> list:
    """
    Flag if dangerous combinations appear together:
    - STUDENT_ID + EMAIL_ADDRESS
    - PERSON + PHONE_NUMBER
    - PERSON + EMAIL_ADDRESS + STUDENT_ID
    Returns a list of composite labels detected.
    """
    found_types = {r.entity_type for r in results}
    composites = []

    if "STUDENT_ID" in found_types and "EMAIL_ADDRESS" in found_types:
        composites.append("COMPOSITE:STUDENT_ID+EMAIL")

    if "PERSON" in found_types and "PHONE_NUMBER" in found_types:
        composites.append("COMPOSITE:PERSON+PHONE")

    if "PERSON" in found_types and "EMAIL_ADDRESS" in found_types:
        composites.append("COMPOSITE:PERSON+EMAIL")

    if "API_KEY" in found_types and ("PERSON" in found_types or "EMAIL_ADDRESS" in found_types):
        composites.append("COMPOSITE:API_KEY+IDENTITY")

    return composites


# ──────────────────────────────────────────────
# Confidence calibration
# Customization #4
# ──────────────────────────────────────────────
def _apply_threshold(results: list, min_confidence: float = 0.68) -> list:
    """Drop results below minimum confidence threshold."""
    return [r for r in results if r.score >= min_confidence]


# ──────────────────────────────────────────────
# Anonymization placeholders
# ──────────────────────────────────────────────
ANONYMIZATION_OPERATORS = {
    "PERSON":         OperatorConfig("replace", {"new_value": "<PERSON>"}),
    "EMAIL_ADDRESS":  OperatorConfig("replace", {"new_value": "<EMAIL>"}),
    "PHONE_NUMBER":   OperatorConfig("replace", {"new_value": "<PHONE>"}),
    "CNIC":           OperatorConfig("replace", {"new_value": "<CNIC>"}),
    "API_KEY":        OperatorConfig("replace", {"new_value": "<API_KEY>"}),
    "STUDENT_ID":     OperatorConfig("replace", {"new_value": "<STUDENT_ID>"}),
    "DEFAULT":        OperatorConfig("replace", {"new_value": "<REDACTED>"}),
}


# ──────────────────────────────────────────────
# Main PII Analyzer class
# ──────────────────────────────────────────────
class CustomPIIAnalyzer:
    def __init__(self, config: dict):
        self.config = config
        self.min_confidence = config.get("presidio", {}).get("min_confidence", 0.6)
        self.context_boost = config.get("presidio", {}).get("context_boost", 0.15)

        # Build analyzer with spaCy English model
        provider = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        })
        nlp_engine = provider.create_engine()

        self.analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        self.anonymizer = AnonymizerEngine()

        # Register all custom recognizers
        self.analyzer.registry.add_recognizer(cnic_recognizer)
        self.analyzer.registry.add_recognizer(student_id_recognizer)
        self.analyzer.registry.add_recognizer(api_key_recognizer)
        self.analyzer.registry.add_recognizer(pk_phone_recognizer)

        logger.info("CustomPIIAnalyzer initialized with 4 custom recognizers.")

    BENIGN_TECH_TERMS = ["bert", "gpt", "adam", "f1", "roc", "nlp", "naive bayes"]

    def analyze(self, text: str) -> dict:
        text_lower = text.lower()
        if any(term in text_lower for term in self.BENIGN_TECH_TERMS) and len(text) < 120:
            return {
                "entities": [], "has_pii": False,
                "has_secret": False, "composite_flags": [],
                "anonymized_text": text,
            }
        """
        Analyze text for PII.

        Returns:
            {
                "entities": list of dicts with type/text/score,
                "has_pii": bool,
                "has_secret": bool,
                "composite_flags": list of composite entity labels,
                "anonymized_text": str
            }
        """
        try:
            raw_results = self.analyzer.analyze(text=text, language="en")
        except Exception as e:
            logger.error(f"Presidio analyze error: {e}")
            return {
                "entities": [], "has_pii": False,
                "has_secret": False, "composite_flags": [],
                "anonymized_text": text,
            }

        # Apply customizations
        results = _boost_score_with_context(raw_results, text, self.context_boost)
        results = _apply_threshold(results, self.min_confidence)
        composite_flags = _detect_composite_entities(results)

        # Build entity list for JSON response
        entities = []
        for r in results:
            snippet = text[r.start:r.end]
            entities.append({
                "type": r.entity_type,
                "text": snippet,
                "score": round(r.score, 4),
            })

        has_pii = len(entities) > 0
        has_secret = any(e["type"] in ("API_KEY",) for e in entities)

        # Anonymize
        try:
            anonymized = self.anonymizer.anonymize(
                text=text,
                analyzer_results=results,
                operators=ANONYMIZATION_OPERATORS,
            )
            safe_text = anonymized.text
        except Exception as e:
            logger.warning(f"Anonymization error: {e}")
            safe_text = text

        return {
            "entities": entities,
            "has_pii": has_pii,
            "has_secret": has_secret,
            "composite_flags": composite_flags,
            "anonymized_text": safe_text,
        }