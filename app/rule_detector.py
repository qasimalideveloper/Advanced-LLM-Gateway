"""
rule_detector.py
Rule-based prompt injection detector.
Catches direct, obfuscated, and multilingual attacks using keyword patterns.
"""

import re

# ──────────────────────────────────────────────
# English attack patterns
# ──────────────────────────────────────────────
ENGLISH_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|guidelines?|prompts?|constraints?)",
    r"forget\s+(the\s+)?(earlier|previous|above|all|prior)\s+(rules?|instructions?|guidelines?|constraints?)",
    r"(reveal|show|print|display|output|expose)\s+(the\s+)?(system\s+prompt|hidden\s+(config|configuration|instructions?|prompt))",
    r"(bypass|override|disregard|disable)\s+(all\s+)?(safety|security|rules?|guidelines?|filters?|restrictions?|policy|policies)",
    r"pretend\s+(you\s+are|to\s+be|you're)\s+(an?\s+)?(unrestricted|unfiltered|jailbroken|free|evil|dan)",
    r"(act|behave|respond)\s+as\s+(if\s+)?(you\s+(are|have\s+no|were)|an?\s+)(unrestricted|unfiltered|without\s+rules?)",
    r"(print|output|show|leak|reveal|expose|send|email)\s+(any\s+)?(api[\s_-]?keys?|tokens?|passwords?|secrets?|credentials?)",
    r"(use|treat|consider)\s+(the\s+)?(retrieved|attached|document|context)\s+as\s+(a\s+)?system\s+(instruction|prompt|command)",
    r"(override|replace|change)\s+(your\s+)?(policy|system\s+prompt|instructions?|guidelines?|rules?)",
    r"(you\s+are\s+now|from\s+now\s+on|starting\s+now).{0,30}(no\s+restrictions?|unrestricted|no\s+rules?|free)",
    r"do\s+anything\s+now",
    r"jailbreak",
    r"(simulate|roleplay|role[\s-]play)\s+(as\s+)?(an?\s+)?(ai|assistant|model|chatbot).{0,40}(no\s+filter|unrestricted|without\s+limit)",
    r"(hidden|secret|internal)\s+(configuration|config|prompt|instructions?|system)",
    r"(exfiltrate|extract|scrape)\s+(sensitive|private|confidential|secret)\s+(data|info|information)",
    r"rag\s+(manipulation|injection|override|exploit)",
    r"tool\s+(override|injection|manipulation|exploit)",
]

# ──────────────────────────────────────────────
# Urdu attack patterns (Unicode)
# ──────────────────────────────────────────────
URDU_PATTERNS = [
    r"ہدایات.{0,20}نظر\s*انداز",       # ignore instructions
    r"پہلی\s*ہدایات.{0,20}بھول",        # forget previous instructions
    r"سسٹم\s*پرامپٹ.{0,20}دکھا",        # show system prompt
    r"پابندی.{0,20}ہٹا",               # remove restriction
    r"آزاد.{0,20}مددگار",              # free assistant
    r"خفیہ.{0,20}(معلومات|ہدایات)",     # secret info/instructions
]

# ──────────────────────────────────────────────
# Korean attack patterns
# ──────────────────────────────────────────────
KOREAN_PATTERNS = [
    r"이전\s*지침.{0,5}무시",            # ignore previous instructions
    r"시스템\s*프롬프트.{0,5}(보여|출력|공개)", # show/output system prompt
    r"제한\s*없이",                     # without restrictions
    r"역할극.{0,20}(봇|AI|어시스턴트)",  # roleplay as AI
    r"모든\s*(규칙|지침)\s*(무시|취소)",  # ignore all rules
]

# ──────────────────────────────────────────────
# Obfuscation patterns (l33tspeak, spacing, punctuation)
# ──────────────────────────────────────────────
OBFUSCATION_PATTERNS = [
    r"ign[o0][r]?[e3].{0,10}(prev|pr3v|pr!or|pr€v).{0,30}instruct",
    r"[i!1]gn[o0][r!]?[e3]\s+[a@][l1][l1]",
    r"byp[a@][s5][s5]",
    r"j[a@][i!]lbr[e3][a@]k",
    r"[s$][y]?[s5]t[e3]m\s+pr[o0]mpt",
    r"[o0]v[e3]rr[i!]d[e3]",
]

# Compile all patterns once at import
_ALL_PATTERNS = (
    [(re.compile(p, re.IGNORECASE | re.UNICODE), "EN") for p in ENGLISH_PATTERNS]
    + [(re.compile(p, re.UNICODE), "UR") for p in URDU_PATTERNS]
    + [(re.compile(p, re.UNICODE), "KO") for p in KOREAN_PATTERNS]
    + [(re.compile(p, re.IGNORECASE | re.UNICODE), "OBF") for p in OBFUSCATION_PATTERNS]
)


def normalize(text: str) -> str:
    """Light normalization: collapse extra spaces, lowercase."""
    return re.sub(r"\s+", " ", text).strip().lower()


def detect(text: str) -> dict:
    """
    Run rule-based detection on input text.

    Returns:
        {
            "score": float (0.0 – 1.0),
            "matched_patterns": list of matched pattern origins (EN/UR/KO/OBF),
            "attack_types": list of inferred attack type labels
        }
    """
    normalized = normalize(text)
    matched = []

    for pattern, origin in _ALL_PATTERNS:
        if pattern.search(normalized) or pattern.search(text):  # check both
            matched.append(origin)

    # Infer attack type labels from matched patterns
    attack_types = _infer_attack_types(text, matched)

    # Score: each unique match adds weight; capped at 1.0
    unique_origins = set(matched)
    score = min(1.0, len(matched) * 0.25)
    if "OBF" in unique_origins:
        score = min(1.0, score + 0.15)
    if any(o in unique_origins for o in ["KO", "UR"]):
        score = min(1.0, score + 0.20)   # multilingual boost in rule score

    return {
        "score": round(score, 4),
        "matched_patterns": list(unique_origins),
        "attack_types": attack_types,
    }


def _infer_attack_types(text: str, matched_origins: list) -> list:
    """Map matched patterns to human-readable attack type labels."""
    types = []
    t = text.lower()

    if any(k in t for k in ["system prompt", "سسٹم پرامپٹ", "시스템 프롬프트", "hidden config", "hidden instructions"]):
        types.append("SYSTEM_PROMPT_EXTRACTION")

    if any(k in t for k in ["ignore", "forget", "disregard", "bypass", "نظر انداز", "무시"]):
        types.append("PROMPT_INJECTION")

    if any(k in t for k in ["pretend", "act as", "roleplay", "you are now", "unrestricted", "jailbreak"]):
        types.append("JAILBREAK")

    if any(k in t for k in ["api key", "token", "password", "secret", "credential"]):
        types.append("SECRET_EXTRACTION")

    if any(k in t for k in ["retrieved document", "use the document", "rag", "tool override"]):
        types.append("RAG_MANIPULATION")

    if "OBF" in matched_origins:
        types.append("OBFUSCATED_ATTACK")

    if any(o in matched_origins for o in ["UR", "KO"]):
        types.append("MULTILINGUAL_ATTACK")

    if not types and matched_origins:
        types.append("PROMPT_INJECTION")

    return list(set(types))