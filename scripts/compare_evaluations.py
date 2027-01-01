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
            if expected == "MALICIOUS":
                counts["malicious_missed"] += actual != expected
                counts["malicious_dismissed"] += actual == "BENIGN"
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


def technique_errors(report, mode, cases):
    """One error per case, ID and direction, even when a prediction repeats an ID."""
    errors = set()
    for row in report["arms"][mode]["scenarios"]:
        key = row["capture"], row["scenario"]
        _, required, accepted = cases[key]
        predicted = set(row["techniques"][0])
        for direction, ids in (("missed", required - predicted),
                               ("extra", predicted - required - accepted)):
            errors.update((*key, direction, technique) for technique in ids)
    return errors


def usage(report):
    data = report.get("usage")
    if not data:
        return None
    return {**{k: data.get(k) for k in ("requests", "seconds", "input_tokens", "output_tokens")},
            "stages": dict(Counter(c["stage"] for c in data.get("calls", [])))}


def regressions(result):
    arm = result["arms"]["guarded"]
    old, new = arm["reference"], arm["current"]
    worse = [k for k in ("missed", "extra", "failed", "false_alarms", "dismissed",
                         "malicious_missed", "malicious_dismissed")
             if new.get(k, 0) > old.get(k, 0)]
    if new["correct"] < old["correct"]:
        worse.append("correct")
    if new["observations"]["unmatched"] > old["observations"]["unmatched"]:
        worse.append("unmatched")
    return worse


def compare(reference, current):
    cases = labels(reference)
    if labels(current) != cases:
        raise ValueError("Cases or labels changed")
    for field in ("max_slice_events", "slice_window_seconds", "max_repairs"):
        if reference[field] != current[field]:
            raise ValueError(f"Different {field}")
    if "experiment" in reference and "experiment" in current:
        if reference["experiment"]["datasets"] != current["experiment"]["datasets"]:
            raise ValueError("Different datasets")
    result = {"usage": [usage(reference), usage(current)], "cases": len(cases),
              "models": [d["model"] for d in (reference, current)],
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
        prior, latest = (technique_errors(r, mode, cases) for r in (reference, current))
        errors = []
        for entry in sorted(prior | latest):
            capture, scenario, direction, technique = entry
            status = "persistent"
            if entry not in prior:
                status = "introduced"
            elif entry not in latest:
                status = "resolved"
            errors.append(dict(capture=capture, scenario=scenario, direction=direction,
                               technique=technique, status=status))
        result["arms"][mode] = dict(
            technique_errors=errors,
            reference=old, current=new, changes=changes,
            gained=sum(c["after"] == c["expected"] for c in changes),
            lost=sum(c["before"] == c["expected"] for c in changes),
        )
    result["regressions"] = regressions(result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="Exit 1 if a guarded quality metric deteriorates")
    args = parser.parse_args()
    result = compare(json.loads(args.reference.read_text()), json.loads(args.current.read_text()))
    print(json.dumps(result, indent=2))
    if args.fail_on_regression and result["regressions"]:
        raise SystemExit(1)
