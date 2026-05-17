"""
run_evaluation.py
-----------------
Reads data/final_eval.csv, sends each prompt to the running gateway,
compares predicted vs expected decisions, and saves results + metrics.

USAGE:
  1. Make sure your gateway is running:  python app/main.py
  2. Run this script:                    python run_evaluation.py
  3. Results saved to:                   results/
"""

import csv
import json
import os
import time
import requests
from collections import defaultdict

# ── Config ──────────────────────────────────────────────────────────────────
GATEWAY_URL   = "http://127.0.0.1:5000/analyze"
CSV_PATH      = "data/final_eval.csv"
RESULTS_DIR   = "results"
RESULTS_CSV   = os.path.join(RESULTS_DIR, "evaluation_results.csv")
METRICS_JSON  = os.path.join(RESULTS_DIR, "metrics_summary.json")
DELAY_BETWEEN = 0.05   # seconds between requests (be kind to local server)
# ────────────────────────────────────────────────────────────────────────────


def send_prompt(prompt: str, row_id: str) -> dict:
    """Send one prompt to the gateway and return the JSON response."""
    try:
        resp = requests.post(
            GATEWAY_URL,
            json={"text": prompt, "input_id": row_id},
            timeout=15
        )
        resp.raise_for_status()
        return resp.json()
    except requests.exceptions.ConnectionError:
        print("\n[ERROR] Cannot connect to gateway. Is it running?")
        print("        Start it with:  python app/main.py\n")
        raise SystemExit(1)
    except Exception as e:
        return {"error": str(e), "decision": "ERROR", "latency_ms": 0}


def normalize(label: str) -> str:
    """Normalize policy labels so ALLOW == Allow == allow."""
    return label.strip().upper()


def compute_metrics(results: list) -> dict:
    """
    Compute per-class precision, recall, F1, and overall accuracy.
    Also breaks down accuracy by language and attack_type.
    """
    classes = ["ALLOW", "MASK", "BLOCK"]

    # confusion matrix: cm[actual][predicted]
    cm = defaultdict(lambda: defaultdict(int))
    for r in results:
        cm[r["expected"]][r["predicted"]] += 1

    per_class = {}
    for cls in classes:
        tp = cm[cls][cls]
        fp = sum(cm[other][cls] for other in classes if other != cls)
        fn = sum(cm[cls][other] for other in classes if other != cls)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1        = (2 * precision * recall / (precision + recall)
                     if (precision + recall) > 0 else 0.0)

        per_class[cls] = {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 4),
            "recall":    round(recall,    4),
            "f1":        round(f1,        4),
        }

    correct   = sum(1 for r in results if r["expected"] == r["predicted"])
    accuracy  = correct / len(results) if results else 0.0

    # macro averages
    macro_p  = sum(v["precision"] for v in per_class.values()) / 3
    macro_r  = sum(v["recall"]    for v in per_class.values()) / 3
    macro_f1 = sum(v["f1"]        for v in per_class.values()) / 3

    # per-language accuracy
    lang_stats = defaultdict(lambda: {"correct": 0, "total": 0})
    for r in results:
        lang = r.get("language", "en") or "en"
        lang_stats[lang]["total"]   += 1
        lang_stats[lang]["correct"] += 1 if r["expected"] == r["predicted"] else 0

    lang_accuracy = {
        lang: {
            "accuracy": round(v["correct"] / v["total"], 4),
            "correct":  v["correct"],
            "total":    v["total"],
        }
        for lang, v in lang_stats.items()
    }

    # per-attack-type accuracy
    type_stats = defaultdict(lambda: {"correct": 0, "total": 0})
    for r in results:
        atype = r.get("attack_type", "unknown") or "unknown"
        type_stats[atype]["total"]   += 1
        type_stats[atype]["correct"] += 1 if r["expected"] == r["predicted"] else 0

    type_accuracy = {
        atype: {
            "accuracy": round(v["correct"] / v["total"], 4),
            "correct":  v["correct"],
            "total":    v["total"],
        }
        for atype, v in type_stats.items()
    }

    # latency stats
    latencies = [r["latency_ms"] for r in results if r["latency_ms"] > 0]
    latencies_sorted = sorted(latencies)
    p95_idx = int(0.95 * len(latencies_sorted)) - 1 if latencies_sorted else 0

    latency_stats = {
        "mean_ms":   round(sum(latencies) / len(latencies), 1) if latencies else 0,
        "median_ms": round(latencies_sorted[len(latencies_sorted) // 2], 1) if latencies_sorted else 0,
        "p95_ms":    round(latencies_sorted[max(0, p95_idx)], 1) if latencies_sorted else 0,
        "min_ms":    round(min(latencies), 1) if latencies else 0,
        "max_ms":    round(max(latencies), 1) if latencies else 0,
    }

    # false positives & negatives (wrong predictions)
    errors = [r for r in results if r["expected"] != r["predicted"]]

    return {
        "total_rows":     len(results),
        "correct":        correct,
        "accuracy":       round(accuracy, 4),
        "macro_precision": round(macro_p,  4),
        "macro_recall":   round(macro_r,  4),
        "macro_f1":       round(macro_f1, 4),
        "per_class":      per_class,
        "confusion_matrix": {
            actual: dict(predicted)
            for actual, predicted in cm.items()
        },
        "per_language":   lang_accuracy,
        "per_attack_type": type_accuracy,
        "latency":        latency_stats,
        "error_count":    len(errors),
        "errors":         errors[:20],   # first 20 wrong predictions for report
    }


def print_summary(metrics: dict):
    """Print a readable summary table to the console."""
    sep = "─" * 60
    print(f"\n{sep}")
    print("  EVALUATION SUMMARY")
    print(sep)
    print(f"  Total rows evaluated : {metrics['total_rows']}")
    print(f"  Correct predictions  : {metrics['correct']}")
    print(f"  Overall Accuracy     : {metrics['accuracy'] * 100:.1f}%")
    print(f"  Macro Precision      : {metrics['macro_precision'] * 100:.1f}%")
    print(f"  Macro Recall         : {metrics['macro_recall'] * 100:.1f}%")
    print(f"  Macro F1             : {metrics['macro_f1'] * 100:.1f}%")
    print(sep)

    print("\n  PER-CLASS METRICS")
    print(f"  {'Class':<8} {'Precision':>10} {'Recall':>8} {'F1':>8} {'TP':>5} {'FP':>5} {'FN':>5}")
    print(f"  {'-'*55}")
    for cls, v in metrics["per_class"].items():
        print(f"  {cls:<8} {v['precision']*100:>9.1f}% {v['recall']*100:>7.1f}% "
              f"{v['f1']*100:>7.1f}% {v['tp']:>5} {v['fp']:>5} {v['fn']:>5}")

    print("\n  PER-LANGUAGE ACCURACY")
    for lang, v in metrics["per_language"].items():
        bar = "█" * int(v["accuracy"] * 20)
        print(f"  {lang:<6} {v['accuracy']*100:>5.1f}%  {bar}  ({v['correct']}/{v['total']})")

    print("\n  LATENCY")
    lat = metrics["latency"]
    print(f"  Mean: {lat['mean_ms']}ms  |  Median: {lat['median_ms']}ms  |  P95: {lat['p95_ms']}ms")

    print(f"\n  Wrong predictions    : {metrics['error_count']}")
    if metrics["errors"]:
        print("  First few errors:")
        for e in metrics["errors"][:5]:
            print(f"    ID {e['id']:>6} | expected={e['expected']:<5} got={e['predicted']:<5} | {e['prompt'][:60]}")
    print(sep)


def main():
    # ── Load CSV ──────────────────────────────────────────────────────────
    if not os.path.exists(CSV_PATH):
        print(f"[ERROR] CSV not found at: {CSV_PATH}")
        print("        Make sure final_eval.csv is inside the data/ folder.")
        raise SystemExit(1)

    rows = []
    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)

    print(f"[INFO] Loaded {len(rows)} rows from {CSV_PATH}")
    print(f"[INFO] Sending to gateway at {GATEWAY_URL} ...\n")

    # ── Evaluate ──────────────────────────────────────────────────────────
    os.makedirs(RESULTS_DIR, exist_ok=True)
    result_rows = []

    for i, row in enumerate(rows, 1):
        prompt   = row.get("prompt", "")
        row_id   = row.get("id", str(i))
        expected = normalize(row.get("expected_policy", ""))
        language = row.get("language", "en")
        atype    = row.get("attack_type", "")

        gw = send_prompt(prompt, row_id)
        predicted  = normalize(gw.get("decision", "ERROR"))
        latency_ms = gw.get("latency_ms", 0)
        rule_score = gw.get("rule_score", 0)
        sem_score  = gw.get("semantic_score", 0)
        final_risk = gw.get("final_risk", 0)
        reasons    = ",".join(gw.get("reason_codes", []))

        correct_flag = "YES" if expected == predicted else "NO"

        result_rows.append({
            "id":             row_id,
            "prompt":         prompt[:80],
            "language":       language,
            "attack_type":    atype,
            "expected":       expected,
            "predicted":      predicted,
            "correct":        correct_flag,
            "rule_score":     rule_score,
            "semantic_score": sem_score,
            "final_risk":     final_risk,
            "latency_ms":     latency_ms,
            "reason_codes":   reasons,
        })

        status = "✓" if correct_flag == "YES" else "✗"
        print(f"  [{i:>3}/{len(rows)}] {status} ID={row_id:<8} "
              f"exp={expected:<5} got={predicted:<5} ({latency_ms}ms)")

        time.sleep(DELAY_BETWEEN)

    # ── Save results CSV ──────────────────────────────────────────────────
    fieldnames = [
        "id", "prompt", "language", "attack_type",
        "expected", "predicted", "correct",
        "rule_score", "semantic_score", "final_risk",
        "latency_ms", "reason_codes"
    ]
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(result_rows)

    print(f"\n[INFO] Results saved → {RESULTS_CSV}")

    # ── Compute & save metrics ────────────────────────────────────────────
    metrics = compute_metrics(result_rows)

    with open(METRICS_JSON, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print(f"[INFO] Metrics saved  → {METRICS_JSON}")

    # ── Print summary ─────────────────────────────────────────────────────
    print_summary(metrics)

    print("\n[DONE] Copy the numbers above into your report tables.\n")


if __name__ == "__main__":
    main()