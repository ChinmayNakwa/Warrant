"""Exercise the offline runner with a tiny model stand-in on CI."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import evaluate_mlx


def test_replay_never_generates_and_refuses_drift(tmp_path, monkeypatch):
    from backend.guardrail import evaluation
    from backend.config import get_settings

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(evaluate_mlx, "identity", lambda folder: {"test": True})
    monkeypatch.setattr("alembic.command.upgrade", lambda *args: None)
    settings = get_settings()
    monkeypatch.setattr(settings, "repair_policy", "classic")
    original = evaluation.run_evaluation

    def small_run(**kwargs):
        return original(capture_names=("small_lab",), **kwargs)

    monkeypatch.setattr(evaluation, "run_evaluation", lambda complete, **kw: small_run(complete=complete, **kw))
    calls = []
    tokenizer = SimpleNamespace(apply_chat_template=lambda *a, **kw: [1, 2, 3])

    def generate(*args, **kwargs):
        calls.append(1)
        yield SimpleNamespace(text='{"verdict":"BENIGN","confidence":0.5}',
                              generation_tokens=10, finish_reason="stop")

    monkeypatch.setitem(sys.modules, "mlx_lm", SimpleNamespace(
        load=lambda *a, **kw: (None, tokenizer), stream_generate=generate))
    monkeypatch.setitem(sys.modules, "mlx_lm.models.cache", SimpleNamespace(
        make_prompt_cache=lambda model: [SimpleNamespace(size=lambda: 0)],
        trim_prompt_cache=lambda cache, n: n))
    monkeypatch.setattr(sys, "argv", ["evaluate_mlx", "test", "default"])
    # Restore the command's environment changes afterwards.
    for key in ("WARRANT_DATABASE_URL", "WARRANT_REPAIR_POLICY", "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"):
        monkeypatch.setenv(key, "test")
    evaluate_mlx.main()
    assert len(calls) == 3
    monkeypatch.setattr(settings, "repair_policy", "adaptive")
    sys.argv.append("--replay-classic")
    evaluate_mlx.main()
    result = json.loads(next(tmp_path.glob("data/evaluation/results_*-replay.json")).read_text())
    assert result["complete"] and result["replayed_from"].endswith("classic")
    assert len(calls) == 3
    monkeypatch.setattr(settings, "max_repairs", settings.max_repairs + 1)
    with pytest.raises(ValueError, match="Classic run must match"):
        evaluate_mlx.main()


def test_controls_are_provisional_and_separate():
    from backend.guardrail.otrf import Decision
    folder = Path("data/review")
    controls = [Decision.model_validate(row) for row in json.loads((folder / "otrf_controls.json").read_text())]
    frozen_ids = {row["id"] for row in json.loads((folder / "otrf_decisions.json").read_text())}
    assert len({d.id for d in controls}) == len(controls) > 0
    assert all(d.status == "pilot" and d.verdict == "BENIGN" and not d.techniques and not d.accepted
               and d.id not in frozen_ids for d in controls)
