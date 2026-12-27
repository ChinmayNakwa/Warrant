import json
from types import SimpleNamespace

import pytest

from backend.config import get_settings
from backend.routes import review


@pytest.fixture
def dashboard(client, user_factory, tmp_path, monkeypatch):
    who = user_factory("reviewer@example.com")
    headers = {"Authorization": "Bearer " + who["access_token"]}
    settings = get_settings()
    monkeypatch.setattr(settings, "evaluation_dir", str(tmp_path))
    monkeypatch.setattr(settings, "ollama_model", "stub")
    ledger = tmp_path / "labels.json"
    ledger.write_text("[]")
    monkeypatch.setattr(review.otrf, "DECISIONS", ledger)
    row = dict(id="a", host="computer", image="mshta.exe", command="mshta sample.hta",
               source="sample.zip", recording_techniques=["T1218.005"], capture="test",
               flags=[], indicator_matches=["T1218.005"])
    monkeypatch.setattr(review, "inventory", lambda: ({"a": row}, {"test": tmp_path}))
    monkeypatch.setattr(review.otrf, "evidence", lambda *a: ("capture", []))
    assert client.get("/api/review").status_code == 401
    assert not client.get("/api/review", headers=headers).json()["can_control"]
    assert client.get("/api/review/candidate/a", headers=headers).status_code == 403
    assert client.post("/api/review/run", headers=headers, json={}).status_code == 403
    monkeypatch.setattr(settings, "evaluation_operator", who["id"])
    return who, headers, ledger


def test_save_and_launch(client, dashboard, monkeypatch):
    who, headers, ledger = dashboard
    url = "/api/review/candidate/a"
    row = client.get(url, headers=headers).json()
    data = dict(revision=row["revision"], status="approved", reason="Reviewed process invocation",
                verdict="SUSPICIOUS", techniques=["T1218.005"])
    assert client.put(url, headers=headers, json=dict(data, techniques=["T9999"])).status_code == 422
    assert client.put(url, headers=headers, json=data).status_code == 200
    assert client.put(url, headers=headers, json=data).status_code == 409
    assert json.loads(ledger.read_text())[0]["reviewer"] == who["id"]
    q = client.get("/api/review", headers=headers).json()
    assert q["items"][0]["status"] == "approved"
    calls = []
    monkeypatch.setattr(review, "subprocess", SimpleNamespace(Popen=lambda args, **kw: calls.append(kw)))
    launch = dict(cohort="approved", repeats=2, model="stub", revision=q["revision"])
    with review.exclusive("run.lock"):
        assert client.post("/api/review/run", headers=headers, json=launch).status_code == 409
    res = client.post("/api/review/run", headers=headers, json=launch)
    assert res.status_code == 202 and res.json()["total"] == 2
    assert calls[0]["env"]["WARRANT_DATABASE_URL"].endswith("/review/review.db")
    assert json.loads((review.directory() / "snapshot.json").read_text())[0]["id"] == "a"
    with review.exclusive("run.lock"):
        assert client.post("/api/review/run/" + res.json()["id"] + "/stop", headers=headers).is_success
        assert (review.directory() / "stop").exists()


def test_dangerous_slice_rejection_only(client, dashboard, monkeypatch):
    _, headers, ledger = dashboard
    monkeypatch.setattr(review.otrf, "slice_risk", lambda events: True)
    url = "/api/review/candidate/a"
    row = client.get(url, headers=headers).json()
    data = dict(revision=row["revision"], status="pilot", reason="Technique ID present", verdict="SUSPICIOUS")
    assert client.put(url, headers=headers, json=data).status_code == 422
    assert client.put(url, headers=headers, json=dict(data, status="rejected")).is_success


def test_pause_resume_and_cancel_frozen_run(client, dashboard, monkeypatch):
    _, headers, _ = dashboard
    monkeypatch.setattr(review, "subprocess", SimpleNamespace(Popen=lambda *a, **kw: None))
    root = review.directory()
    api = "/api/review/run"
    q = client.get("/api/review", headers=headers).json()
    job = dict(id="fixture", model=q["model"], provider=q["provider"], state="running")
    review.save(root / "status.json", job)
    with review.exclusive("run.lock"):
        assert client.post(api+"/fixture/pause", headers=headers).is_success
        assert (root / "manual").exists()
        assert client.post(api+"/fixture/resume", headers=headers).status_code == 409
    review.save(root / "status.json", {**job, "state":"paused"})
    assert client.post(api+"/fixture/resume", headers=headers).json()["state"] == "starting"
    assert not (root / "manual").exists()
    assert client.get(api, headers=headers).json()["state"] == "failed"
    assert client.post(api+"/fixture/retry", headers=headers).is_success
    assert client.post(api+"/fixture/stop", headers=headers).json()["state"] == "stopped"
