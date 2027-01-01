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


def test_exact_error_transitions_and_guarded_regressions():
    old, new = report(), report()
    old["arms"]["guarded"]["scenarios"][1]["techniques"] = [["T1027", "T1105", "T1059"]]
    rows = new["arms"]["guarded"]["scenarios"]
    rows[1]["techniques"] = [["T1027", "T1027", "T1059"]]
    rows.reverse()
    new["usage"] = {"requests": 1, "calls": [{"stage": "repair", "key": "private"}]}
    result = compare(old, new)
    assert result["regressions"] == ["missed"]
    assert result["usage"][1]["stages"] == {"repair": 1}
    assert "private" not in str(result)
    assert [(e["technique"], e["status"]) for e in result["arms"]["guarded"]["technique_errors"]] == [
        ("T1027", "persistent"), ("T1105", "introduced")]
    reverse = compare(new, old)
    assert not reverse["regressions"]
    assert reverse["arms"]["guarded"]["technique_errors"][1]["status"] == "resolved"


def test_different_telemetry_is_not_a_paired_comparison():
    with pytest.raises(ValueError, match="datasets"):
        compare(dict(report(), experiment={"datasets": {"lab": "a"}}),
                dict(report(), experiment={"datasets": {"lab": "b"}}))


def test_malicious_regressions_do_not_hide_behind_equal_accuracy():
    old, new = report(), report()
    old["arms"]["guarded"]["scenarios"][2]["verdicts"] = ["BENIGN"]
    malicious = new["arms"]["guarded"]["scenarios"][1]
    malicious["verdicts"] = ["BENIGN"]
    assert compare(old, new)["regressions"] == ["malicious_missed", "malicious_dismissed"]
    malicious["verdicts"] = ["SUSPICIOUS"]
    assert compare(old, new)["regressions"] == ["malicious_missed"]
