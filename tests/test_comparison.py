import copy

import pytest

from scripts.compare_evaluations import compare


def report():
    cases = [
        dict(capture="lab", name=str(i), expected_verdict=v, expected_techniques=t,
             accepted_techniques=["T1059"] if i == 1 else [])
        for i, (v, t) in enumerate([("BENIGN", []), ("MALICIOUS", ["T1105"]), ("SUSPICIOUS", [])])
    ]
    predictions = [
        dict(capture="lab", scenario=c["name"], expected_verdict=c["expected_verdict"],
             expected_techniques=c["expected_techniques"], verdicts=[c["expected_verdict"]],
             techniques=[c["expected_techniques"]])
        for c in cases
    ]
    return dict(complete=True, repeats=1, repeats_done=1, benchmark_version=2, model="mock",
                max_slice_events=120, slice_window_seconds=120, max_repairs=2, repair_policy="classic",
                scenarios=cases, arms={mode: dict(scenarios=copy.deepcopy(predictions),
                                                 raw_support={"unmatched": 1}, model_calls=3)
                                       for mode in ("baseline", "filtered", "enforce_only", "guarded")})


def test_paired_cases_preserve_failures_and_accepted_techniques():
    old, new = report(), report()
    rows = new["arms"]["guarded"]["scenarios"]
    rows[0]["verdicts"] = ["MALICIOUS"]
    rows[1].update(verdicts=["BENIGN"], techniques=[["T1059", "T1105"]])
    rows[2]["verdicts"] = ["FAILED"]
    rows.reverse()
    comparison = compare(old, new)["arms"]["guarded"]
    assert comparison["lost"] == 3 and comparison["gained"] == 0
    scores = comparison["current"]
    assert scores["false_alarms"] == scores["dismissed"] == scores["positive_failed"] == 1
    assert scores["correct"] == scores["abstained"] == 0
    assert scores["precision"] == scores["recall"] == 1


@pytest.mark.parametrize("change", ["partial", "repeat", "label", "duplicate", "missing", "window"])
def test_require_matching_completed_reports(change):
    new = report()
    if change == "partial":
        new["complete"] = False
    elif change == "repeat":
        new["repeats"] = 2
    elif change == "label":
        new["scenarios"][0]["accepted_techniques"] = ["T1105"]
    elif change == "duplicate":
        new["scenarios"].append(new["scenarios"][0])
    elif change == "missing":
        new["arms"]["filtered"]["scenarios"].pop()
    else:
        new["slice_window_seconds"] += 1
    with pytest.raises(ValueError):
        compare(report(), new)
