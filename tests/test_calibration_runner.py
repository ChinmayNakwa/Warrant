"""No external inference or staged OTRF downloads are needed for these checks."""
import json
import sys
from pathlib import Path

import pytest

from backend.config import get_settings
from backend.guardrail import evaluation
from backend.guardrail.live import Journal
from backend.guardrail.otrf import Decision
from scripts import evaluate_nemotron, replay_calibration


def test_holdout_is_provisional_and_separate():
    folder = Path("data/review")
    used = {r["id"] for f in ("decisions", "controls")
            for r in json.loads((folder/f"otrf_{f}.json").read_text())}
    cases = [Decision.model_validate(r) for r in json.loads((folder/"otrf_holdout.json").read_text())]
    assert len({d.id for d in cases}) == len(cases) == 4
    assert all(d.id not in used and d.status == "pilot" for d in cases)


def test_offline_replay_rejects_wrong_request(tmp_path, monkeypatch):
    source = tmp_path / "saved"
    source.mkdir()
    j = Journal(source, partial=False)
    j.request = lambda *_: '{"verdict":"BENIGN","confidence":0.9}'
    run = evaluation.run_evaluation
    run(j, journal=j, repeats=1, model="test", capture_names=("small_lab",))
    monkeypatch.setattr(evaluation, "run_evaluation",
                        lambda *a, **kw: run(*a, capture_names=("small_lab",), **kw))
    monkeypatch.setattr("alembic.command.upgrade", lambda *a: None)
    monkeypatch.setenv("WARRANT_DATABASE_URL", get_settings().database_url)
    monkeypatch.setenv("WARRANT_REPAIR_POLICY", get_settings().repair_policy)
    out = tmp_path / "out.json"
    monkeypatch.setattr(sys, "argv", ["replay", str(source), "--cohort", "default", "--out", str(out)])
    replay_calibration.main()
    assert json.loads(out.read_text())["replay_type"] == "calibration"
    with pytest.raises(SystemExit):
        replay_calibration.main()
    log = source / "calls0.json"
    calls = json.loads(log.read_text())
    calls[0]["key"] = "different"
    log.write_text(json.dumps(calls))
    sys.argv[-1] = str(tmp_path / "another.json")
    with pytest.raises(evaluation.SuspendEvaluation, match="prompt mismatch"):
        replay_calibration.main()


def test_no_fallback_when_secondary_key_missing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WARRANT_OPENROUTER_API_KEY", "fake")
    monkeypatch.delenv("WARRANT_OPENROUTER_API_KEY_2", raising=False)
    monkeypatch.setattr(sys, "argv", ["bench", "pilot", "--key", "secondary", "--checkpoint", "pilot"])
    with pytest.raises(SystemExit):
        evaluate_nemotron.main()
    assert not (tmp_path / "data").exists()
