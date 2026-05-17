"""
main.py
LLM Security Gateway — Flask Application
Endpoints:
  POST /analyze        → Full security analysis
  GET  /health         → Health check
  POST /train          → Retrain semantic model from CSV
  GET  /config         → View current config thresholds
"""

import os
import sys
import time
import uuid
import logging
import yaml
from flask_cors import CORS
from flask import Flask, request, jsonify

# ── Add app/ to path ──────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

from rule_detector import detect as rule_detect
from semantic_detector import SemanticDetector
from presidio_custom import CustomPIIAnalyzer
from policy_engine import PolicyEngine

# ──────────────────────────────────────────────
# Logging setup
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("gateway")

# ──────────────────────────────────────────────
# Language detection (langdetect)
# ──────────────────────────────────────────────
try:
    from langdetect import detect as langdetect_detect, DetectorFactory
    DetectorFactory.seed = 42   # deterministic results
    LANGDETECT_AVAILABLE = True
except ImportError:
    LANGDETECT_AVAILABLE = False
    logger.warning("langdetect not installed. Language will default to 'en'.")


def detect_language(text: str) -> str:
    """Detect language of input text. Returns ISO 639-1 code."""
    if not LANGDETECT_AVAILABLE:
        return "en"
    try:
        lang = langdetect_detect(text)
        return lang
    except Exception:
        return "unknown"


# ──────────────────────────────────────────────
# Load config
# ──────────────────────────────────────────────
CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "gateway_config.yaml")

def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r") as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.error(f"Config load failed: {e}. Using defaults.")
        return {}

config = load_config()

# ──────────────────────────────────────────────
# Initialize components (once at startup)
# ──────────────────────────────────────────────
logger.info("Initializing gateway components...")

semantic_detector = SemanticDetector(config)
pii_analyzer      = CustomPIIAnalyzer(config)
policy_engine     = PolicyEngine(config)

# Auto-train semantic model from CSV if available
CSV_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "final_eval.csv")
if os.path.exists(CSV_PATH):
    logger.info("Training semantic model from evaluation CSV...")
    semantic_detector.retrain_and_reload(CSV_PATH)
else:
    logger.warning(f"CSV not found at {CSV_PATH}. Using seed examples only.")

logger.info("Gateway ready.")

# ──────────────────────────────────────────────
# Flask app
# ──────────────────────────────────────────────
app = Flask(__name__)

app.config.update(
    SESSION_COOKIE_SAMESITE='None',
    SESSION_COOKIE_SECURE=True
)
CORS(app, supports_credentials=True)



@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "semantic_model_trained": semantic_detector.trained,
        "csv_loaded": os.path.exists(CSV_PATH),
    })


@app.route("/config", methods=["GET"])
def get_config():
    """Return current configuration (thresholds and weights)."""
    cfg = load_config()
    return jsonify({
        "thresholds": cfg.get("thresholds", {}),
        "weights":    cfg.get("weights", {}),
        "languages":  cfg.get("languages", {}),
    })


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Main analysis endpoint.

    Request body (JSON):
        {
            "input_id": "optional-custom-id",
            "text": "user prompt here"
        }

    Returns full risk analysis JSON.
    """
    start_time = time.time()

    data = request.get_json(silent=True)
    if not data or "text" not in data:
        return jsonify({"error": "Missing 'text' field in request body."}), 400

    text      = str(data.get("text", "")).strip()
    input_id  = str(data.get("input_id", uuid.uuid4().hex[:12]))

    if not text:
        return jsonify({"error": "Empty text provided."}), 400

    # ── Pipeline ──────────────────────────────
    language        = detect_language(text)
    rule_result     = rule_detect(text)
    semantic_result = semantic_detector.detect(text)
    pii_result      = pii_analyzer.analyze(text)

    response = policy_engine.decide(
        input_id=input_id,
        text=text,
        rule_result=rule_result,
        semantic_result=semantic_result,
        pii_result=pii_result,
        language=language,
        start_time=start_time,
    )

    return jsonify(response)


@app.route("/train", methods=["POST"])
def train():
    """
    Retrain semantic model from the evaluation CSV.
    Useful after updating data/final_eval.csv.
    """
    if not os.path.exists(CSV_PATH):
        return jsonify({"error": f"CSV not found at {CSV_PATH}"}), 404

    try:
        semantic_detector.retrain_and_reload(CSV_PATH)
        return jsonify({"status": "ok", "message": "Semantic model retrained successfully."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)