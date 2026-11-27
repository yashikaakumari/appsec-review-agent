"""Measure the scanner against labelled code samples."""
import json
from pathlib import Path

from appsec_agent.scanner import scan_source

DATASET = Path(__file__).resolve().parent.parent / "datasets" / "scanner_eval.json"


def evaluate(dataset=DATASET):
    cases = json.loads(Path(dataset).read_text(encoding="utf-8"))
    true_positive = false_positive = false_negative = 0
    mistakes = []
    for case in cases:
        expected = set(case["expected"])
        found = {finding.rule_id for finding in scan_source(case["code"])}
        true_positive += len(expected & found)
        false_positive += len(found - expected)
        false_negative += len(expected - found)
        if found != expected:
            mistakes.append({"code": case["code"], "expected": sorted(expected), "found": sorted(found)})

    reported = true_positive + false_positive
    actual = true_positive + false_negative
    return {
        "cases": len(cases),
        "precision": true_positive / reported if reported else 0.0,
        "recall": true_positive / actual if actual else 0.0,
        "mistakes": mistakes,
    }
