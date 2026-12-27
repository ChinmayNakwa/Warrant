"""Compare two completed single-pass Warrant reports without publishing raw prompts."""
import argparse
import json
from collections import Counter
from pathlib import Path


def labels(report):
    if (not report["complete"] or report["repeats"] != 1 or report["repeats_done"] != 1
            or report["benchmark_version"] != 2):
        raise ValueError("Expected a complete, single-pass v2 evaluation")
    cases = {}
    for row in report["scenarios"]:
        key = row["capture"], row["name"]
        if key in cases:
            raise ValueError("Duplicate case")
        cases[key] = (row["expected_verdict"], frozenset(row["expected_techniques"]),
                      frozenset(row["accepted_techniques"]))
    if not cases:
        raise ValueError("Empty cohort")
    return cases


def score(report, mode, cases):
    arm = report["arms"][mode]
    counts = Counter()
    answers = {}
    for row in arm["scenarios"]:
        key = row["capture"], row["scenario"]
        if key in answers or key not in cases:
            raise ValueError("Unexpected or repeated prediction")
        expected, required, accepted = cases[key]
        if expected != row["expected_verdict"] or required != set(row["expected_techniques"]):
            raise ValueError("Prediction labels disagree with cohort")
        actual, = row["verdicts"]
        techniques, = row["techniques"]
        answers[key] = actual
        counts["correct"] += actual == expected
        counts["failed"] += actual == "FAILED"
        if expected == "BENIGN":
            counts["benign"] += 1
            counts["false_alarms"] += actual == "MALICIOUS"
            counts["benign_flagged_suspicious"] += actual == "SUSPICIOUS"
        elif expected in ("MALICIOUS", "SUSPICIOUS"):
            counts["positive"] += 1
            counts["dismissed"] += actual == "BENIGN"
            counts["abstained"] += actual == "INSUFFICIENT_EVIDENCE"
            counts["positive_failed"] += actual == "FAILED"
            counts["over_escalated"] += expected == "SUSPICIOUS" and actual == "MALICIOUS"
        counts["matched"] += len(set(techniques) & required)
        counts["extra"] += len(set(techniques) - required - accepted)
        counts["missed"] += len(required - set(techniques))
    if answers.keys() != cases.keys():
        raise ValueError("Missing predictions")
    matched = counts["matched"]
    for metric, error in [("precision", "extra"), ("recall", "missed")]:
        denom = matched + counts[error]
        counts[metric] = matched / denom if denom else None
    return dict(counts, calls=arm["model_calls"], observations=arm["raw_support"]), answers


def compare(reference, current):
    cases = labels(reference)
    if labels(current) != cases:
        raise ValueError("Cases or labels changed")
    for field in ("max_slice_events", "slice_window_seconds", "max_repairs"):
        if reference[field] != current[field]:
            raise ValueError(f"Different {field}")
    result = {"cases": len(cases), "models": [d["model"] for d in (reference, current)],
              "policies": [d["repair_policy"] for d in (reference, current)], "arms": {}}
    for mode in ("baseline", "filtered", "enforce_only", "guarded"):
        old, before = score(reference, mode, cases)
        new, after = score(current, mode, cases)
        changes = []
        for key, (expected, _, _) in cases.items():
            if before[key] == after[key]:
                continue
            changes.append(dict(capture=key[0], scenario=key[1], expected=expected,
                                before=before[key], after=after[key]))
        result["arms"][mode] = dict(
            reference=old, current=new, changes=changes,
            gained=sum(c["after"] == c["expected"] for c in changes),
            lost=sum(c["before"] == c["expected"] for c in changes),
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(json.loads(args.reference.read_text()),
                             json.loads(args.current.read_text())), indent=2))
