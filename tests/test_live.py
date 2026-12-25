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
