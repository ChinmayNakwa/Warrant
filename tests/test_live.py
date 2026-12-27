import httpx
import pytest

from backend.config import get_settings
from backend.guardrail.evaluation import SuspendEvaluation, run_evaluation
from backend.guardrail.live import Journal, status


def test_resume_after_quota_keeps_draft_and_completed_cases(tmp_path):
    journal = Journal(tmp_path)
    calls = []
    def provider(system, prompt):
        calls.append(prompt)
        if len(calls) == 4:
            journal.observe(httpx.Response(429, headers={
                "x-ratelimit-reset": "2100000000000", "x-ratelimit-limit": "50"}))
        return '{"verdict":"BENIGN","confidence":0.5}'

    def run(j):
        j.request = provider
        return run_evaluation(j, model="fake", repeats=1, capture_names=("small_lab",),
                              include_self_review=True, journal=j)

    partial = run(journal)
    assert not partial["complete"] and len(partial["scenarios"]) == 1
    assert status(tmp_path)["reset"] == 2100000000
    assert status(tmp_path)["partial"] == 1
    (tmp_path / "pause").unlink()
    full = run(Journal(tmp_path))
    assert full["complete"] and len(calls) == 7
    assert "<<<DRAFT " in calls[4]
    assert status(tmp_path)["completed"] == 3


def test_manual_pause_prevents_network(tmp_path):
    journal = Journal(tmp_path)
    scenario = dict(capture="test", name="case")
    journal.order([scenario])
    journal.begin(scenario)
    (tmp_path / "manual").touch()
    with pytest.raises(SuspendEvaluation):
        journal("system", "draft")


def test_operator_control(client, user_factory, tmp_path, monkeypatch):
    who = user_factory("operator@example.com")
    headers = {"Authorization": "Bearer " + who["access_token"]}
    monkeypatch.setattr(get_settings(), "evaluation_dir", str(tmp_path))
    root = tmp_path / "live"
    root.mkdir()
    (root / "pause").write_text("(429, '2100000000000', '50')")
    url = "/api/evaluation/live"
    assert client.get(url).status_code == 401
    assert client.post(url+"/pause", headers=headers).status_code == 403
    monkeypatch.setattr(get_settings(), "evaluation_operator", who["id"])
    assert client.post(url+"/pause", headers=headers).json()["state"] == "paused"
    assert client.post(url+"/resume", headers=headers).json()["state"] == "quota"


def test_multiple_repeats_replay_without_network_and_reject_drift(tmp_path, monkeypatch):
    calls = []

    def evaluate():
        j = Journal(tmp_path, partial=False)
        def request(system, prompt):
            calls.append(prompt)
            if len(calls) == 5:
                raise SuspendEvaluation()
            return '{"verdict":"BENIGN","confidence":0.7}'
        j.request = request
        return run_evaluation(j, model="mock", repeats=2, journal=j, capture_names=("small_lab",))

    with pytest.raises(SuspendEvaluation):
        evaluate()
    result = evaluate()
    assert result["complete"] and len(calls) == 7
    assert result["usage"]["requests"] == 6
    assert result["usage"]["input_tokens"] is None
    assert evaluate()["usage"] == result["usage"] and len(calls) == 7
    monkeypatch.setattr(get_settings(), "max_slice_events", 42)
    with pytest.raises(ValueError, match="Experiment changed"):
        evaluate()
    assert len(calls) == 7


def test_refuses_prompt_drift_and_retries_transient_error(tmp_path, monkeypatch):
    from backend.llm import ModelError
    import time
    calls = []
    def request(system, prompt):
        calls.append(prompt)
        if len(calls) < 3:
            raise ModelError("openrouter returned HTTP 503")
        return '{"verdict":"BENIGN","confidence":0.7}'
    monkeypatch.setattr(time, "sleep", lambda t: None)
    j = Journal(tmp_path)
    scenario = dict(capture="test", name="case")
    j.order([scenario])
    j.begin(scenario)
    j.request = request
    j("original", "one")
    assert j.records[0]["retries"] == 2
    j.begin(scenario)
    with pytest.raises(SuspendEvaluation, match="mismatch"):
        j("different", "one")
    assert len(calls) == 3


def test_retry_time_supports_header_formats(monkeypatch):
    import time
    from backend.guardrail.live import retry_time
    monkeypatch.setattr(time, "time", lambda: 1000)
    assert retry_time({"retry-after": "17"}) == 1017
    assert retry_time({"retry-after": "Thu, 01 Jan 1970 00:20:00 GMT"}) == 1200
    assert retry_time({"retry-after": "bad", "x-ratelimit-reset": "bad"}) == 1120


def test_truncation_recovery_is_bounded_and_replayable(tmp_path):
    from backend.llm import TruncatedReply
    prompts = []

    def request(system, prompt):
        prompts.append(prompt)
        if len(prompts) in (1, 3, 4):
            raise TruncatedReply()
        return '{"verdict":"BENIGN","confidence":0.5}'

    def run():
        journal = Journal(tmp_path, partial=False)
        journal.request = request
        return run_evaluation(journal, model="mock", repeats=1, capture_names=("small_lab",), journal=journal)

    result = run()
    assert len(prompts) == 5
    assert "shorter" in prompts[1] and "shorter" in prompts[3]
    assert result["guardrail"]["failed_runs"] == 1
    assert result["usage"]["outcomes"] == {"truncated": 3, "ok": 2}
    assert run()["usage"] == result["usage"]
    assert len(prompts) == 5


def test_named_cli_checkpoint_reuses_replies(tmp_path, monkeypatch):
    import json
    from backend.guardrail import evaluation
    monkeypatch.setattr(get_settings(), "evaluation_dir", str(tmp_path))
    monkeypatch.setattr(get_settings(), "llm_provider", "openrouter")
    requests = []

    def fake(system, prompt):
        requests.append(prompt)
        return '{"verdict":"BENIGN","confidence":0.7}'

    monkeypatch.setattr(evaluation, "select_completer", lambda *a, **kw: (fake, "mock"))
    args = ["--captures", "small_lab", "--repeats", "1", "--checkpoint", "test-1"]
    evaluation.main(args)
    evaluation.main(args)
    assert len(requests) == 3
    result = json.loads(next(tmp_path.glob("results*.json")).read_text())
    assert result["complete"] and result["usage"]["requests"] == 3
    assert "api_key" not in json.dumps(result["experiment"])
