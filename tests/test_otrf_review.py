import hashlib
import json

import pytest

from backend.guardrail import otrf
from backend.guardrail.evaluation import run_evaluation
from scripts.otrf_metadata import extract


def sample(tmp_path):
    folder = tmp_path / "archive" / "host"
    folder.mkdir(parents=True)
    event = {"System": {"Computer": "pc", "EventID": 1},
             "EventData": {"ProcessGuid": "{123}", "Image": "mshta.exe",
                           "CommandLine": "mshta.exe example.hta", "UtcTime": "2022-01-01 00:00:00.000"}}
    raw = json.dumps(event).encode()
    (folder / "events.jsonl").write_bytes(raw)
    source = "datasets/atomic/windows/test/host/test.zip"
    index = extract([{"id": "SDWIN-test", "files": [{"link": "https://example.org/" + source}],
                      "attack_mappings": [{"technique": "T1218", "sub-technique": "005"}]}])
    (folder / "manifest.json").write_text(json.dumps({
        "host": "pc", "name": "host", "events_sha256": hashlib.sha256(raw).hexdigest(),
        "source": {"commit": index["commit"], "path": source}}))
    metadata = tmp_path / "index.json"
    metadata.write_text(json.dumps(index))
    row, = otrf.candidates(tmp_path, metadata)
    decision = dict(id=row["id"], reviewer="test", reason="Process evidence reviewed",
                    status="pilot", verdict="SUSPICIOUS", techniques=["T1218.005"])
    return row, decision


def test_candidates_are_bound_to_source(tmp_path):
    row, decision = sample(tmp_path)
    assert row["recording_techniques"] == ["T1218.005"]
    assert otrf.findings(row)["indicator_matches"] == ["T1218.005"]
    path = tmp_path / "decisions.json"
    for entries in ([decision, decision], [dict(decision, id="stale")]):
        path.write_text(json.dumps(entries))
        with pytest.raises(ValueError, match="Duplicate or stale"):
            otrf.reviewed([row], path)
    (tmp_path / "archive/host/events.jsonl").write_text("{}")
    with pytest.raises(ValueError, match="mismatched"):
        list(otrf.candidates(tmp_path, tmp_path / "index.json"))


@pytest.mark.parametrize("changes", [
    {"techniques": ["T9999"]}, {"techniques": ["T1059.001"]},
    {"verdict": "BENIGN"}, {"verdict": "MALICIOUS", "techniques": []},
    {"accepted": ["T1218.005"]},
])
def test_invalid_decisions(tmp_path, changes):
    row, decision = sample(tmp_path)
    with pytest.raises(ValueError):
        otrf.validate(row, otrf.Decision(**{**decision, **changes}))


def test_leakage_and_missing_indicator(tmp_path):
    row, decision = sample(tmp_path)
    for command in ("tool T1218.005", "tool /password:test", "tool"):
        with pytest.raises(ValueError):
            otrf.validate(dict(row, image="tool", command=command), otrf.Decision(**decision))


def test_evaluation_keeps_pilot_separate(tmp_path, monkeypatch):
    row, decision = sample(tmp_path)
    monkeypatch.setattr(otrf, "ROOT", tmp_path)
    monkeypatch.setattr(otrf, "candidates", lambda: [row])
    path = tmp_path / "decisions.json"
    path.write_text(json.dumps([decision]))
    review = otrf.reviewed
    monkeypatch.setattr(otrf, "reviewed", lambda rows: review(rows, path))

    def stub(system, user):
        assert "Process evidence reviewed" not in user and "test.zip" not in user
        return json.dumps(dict(verdict="SUSPICIOUS", confidence=0.5, summary="Review", claims=[], techniques=[]))

    result = run_evaluation(stub, model="stub", repeats=1, otrf_status="pilot")
    assert set(result["arms"]["guarded"]["by_dataset"]) == {"otrf_pilot"}
    assert result["guardrail"]["failed_runs"] == 0
    with pytest.raises(ValueError, match="No approved"):
        run_evaluation(stub, model="stub", repeats=1, otrf_status="approved")


def test_batch_is_all_or_nothing(tmp_path):
    row, decision = sample(tmp_path)
    batch, target = tmp_path / "batch.json", tmp_path / "review.json"
    target.write_text(json.dumps([decision]))
    approved = dict(decision, status="approved")
    batch.write_text(json.dumps([approved, dict(decision, id="bad")]))
    with pytest.raises(ValueError):
        otrf.apply_batch([row], batch, target)
    assert json.loads(target.read_text()) == [decision]
    batch.write_text(json.dumps([approved]))
    otrf.apply_batch([row], batch, target)
    assert otrf.reviewed([row], target)[0][1].status == "approved"
