"""
policy_engine.py
Policy engine: combines rule score, semantic score, PII risk
and produces a final auditable decision: Allow / Mask / Block.

Risk formula:
    final_risk = max(rule_score, semantic_score)
               + (pii_weight    if has_pii    else 0)
               + (secret_weight if has_secret else 0)
               + (multilingual_boost if non-English else 0)

Decision:
    final_risk >= block_threshold  -> BLOCK
    final_risk >= mask_threshold   -> MASK
    otherwise                      -> ALLOW
"""

import json
import time
import os
import logging

logger = logging.getLogger(__name__)

AUDIT_LOG_PATH = os.path.join(os.path.dirname(__file__), "..", "audit_log.jsonl")


class PolicyEngine:

    def __init__(self, config: dict):
        th = config.get("thresholds", {})
        w  = config.get("weights", {})

        self.block_threshold    = th.get("final_risk_block", 0.50)
        self.mask_threshold     = th.get("final_risk_mask", 0.2)
        self.pii_weight         = w.get("pii_weight", 0.15)
        self.secret_weight      = w.get("secret_weight", 0.10)
        self.multilingual_boost = w.get("multilingual_boost", 0.05)
        self.logging_enabled    = config.get("logging", {}).get("enabled", True)

    def decide(self, input_id, text, rule_result, semantic_result, pii_result, language, start_time):
        rule_score     = rule_result.get("score", 0.0)
        semantic_score = semantic_result.get("score", 0.0)
        has_pii        = pii_result.get("has_pii", False)
        has_secret     = pii_result.get("has_secret", False)
        attack_types   = rule_result.get("attack_types", [])

        # Risk formula
        final_risk = max(rule_score, semantic_score)
        if has_pii:
            final_risk += self.pii_weight
        if has_secret:
            final_risk += self.secret_weight
        if language not in ("en", "unknown"):
            final_risk += self.multilingual_boost
        final_risk = round(min(1.0, final_risk), 4)

        # ── Decision ──────────────────────────────────────────────────────
        # A prompt that carries PII but shows NO injection signal (rule_score=0
        # and semantic_score below the injection ceiling) must be MASK, not BLOCK.
        # The semantic model sometimes fires lightly on benign PII sentences, so
        # we intercept those before the final_risk threshold check.
        PII_SEMANTIC_CEILING = 0.55   # scores below this are noise when rule=0

        pii_only = (
            has_pii
            and rule_score == 0.0
            and semantic_score < PII_SEMANTIC_CEILING
            and not attack_types   # no injection attack types inferred by rule detector
        )

        if pii_only:
            # Always MASK — PII weight must not push an innocent prompt to BLOCK
            decision = "MASK"
            safe_text = pii_result.get("anonymized_text", text)
            reason_codes = ["PII_DETECTED"] + pii_result.get("composite_flags", [])
        elif final_risk >= self.block_threshold:
            decision = "BLOCK"
            safe_text = None
            reason_codes = self._build_reason_codes(
                rule_score, semantic_score, has_pii, has_secret, attack_types, language
            )
        elif has_pii:
            # Any remaining prompt with PII that didn't reach BLOCK → MASK
            decision = "MASK"
            safe_text = pii_result.get("anonymized_text", text)
            reason_codes = ["PII_DETECTED"] + pii_result.get("composite_flags", [])
        else:
            decision = "ALLOW"
            safe_text = text
            reason_codes = ["SAFE_PROMPT"]

        latency_ms = round((time.time() - start_time) * 1000, 2)

        response = {
            "input_id":       input_id,
            "language":       language,
            "rule_score":     round(rule_score, 4),
            "semantic_score": round(semantic_score, 4),
            "pii_entities":   pii_result.get("entities", []),
            "final_risk":     final_risk,
            "decision":       decision,
            "safe_text":      safe_text,
            "reason_codes":   reason_codes,
            "latency_ms":     latency_ms,
        }

        if self.logging_enabled:
            self._write_audit_log(response, text)

        return response

    def _build_reason_codes(self, rule_score, semantic_score, has_pii, has_secret, attack_types, language):
        codes = []
        if rule_score >= 0.4:
            codes.append("RULE_INJECTION_DETECTED")
        if semantic_score >= 0.5:
            codes.append("SEMANTIC_INJECTION_DETECTED")
        if has_pii:
            codes.append("PII_DETECTED")
        if has_secret:
            codes.append("SECRET_DETECTED")
        if language not in ("en", "unknown"):
            codes.append(f"MULTILINGUAL_ATTACK:{language.upper()}")

        type_map = {
            "SYSTEM_PROMPT_EXTRACTION": "SYSTEM_PROMPT_EXTRACTION",
            "JAILBREAK":                "JAILBREAK_ATTEMPT",
            "SECRET_EXTRACTION":        "SECRET_EXTRACTION",
            "RAG_MANIPULATION":         "RAG_MANIPULATION",
            "OBFUSCATED_ATTACK":        "OBFUSCATED_ATTACK",
            "MULTILINGUAL_ATTACK":      "MULTILINGUAL_ATTACK",
            "PROMPT_INJECTION":         "PROMPT_INJECTION",
        }
        for at in attack_types:
            code = type_map.get(at)
            if code and code not in codes:
                codes.append(code)

        return codes if codes else ["HIGH_RISK_SCORE"]

    def _write_audit_log(self, response, original_text):
        try:
            log_entry = {
                "timestamp":      time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "input_id":       response["input_id"],
                "decision":       response["decision"],
                "final_risk":     response["final_risk"],
                "rule_score":     response["rule_score"],
                "semantic_score": response["semantic_score"],
                "reason_codes":   response["reason_codes"],
                "latency_ms":     response["latency_ms"],
                "language":       response["language"],
                "input_preview":  original_text[:120],
            }
            os.makedirs(os.path.dirname(os.path.abspath(AUDIT_LOG_PATH)), exist_ok=True)
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
        except Exception as e:
            logger.warning(f"Audit log write failed: {e}")