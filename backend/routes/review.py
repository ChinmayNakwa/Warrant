"""OTRF queue, operator decisions and isolated evaluation jobs."""
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.auth import get_current_user
from backend.config import get_settings
from backend.database import SessionLocal
from backend.guardrail import otrf
from backend.guardrail.live import save
from backend.llm import NoModelConfigured, select_completer

router = APIRouter(prefix="/api/review", tags=["review"])


def operator(user=Depends(get_current_user)):
    if user.id != get_settings().evaluation_operator:
        raise HTTPException(403, "Evaluation operator access required.")
    return user


def directory():
    root = Path(get_settings().evaluation_dir).resolve() / "review"
    root.mkdir(parents=True, exist_ok=True)
    return root


@contextmanager
def exclusive(name):
    import fcntl
    with (directory() / name).open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise HTTPException(409, "Another operation is in progress. Refresh and try again.")
        yield handle


@lru_cache(maxsize=1)
def catalog(version):
    rows = {r["id"]: {**r, **otrf.findings(r)} for r in otrf.candidates()}
    return rows, {p.parent.name: p.parent for p in otrf.ROOT.glob("*/*/manifest.json")}


def inventory():
    paths = sorted(otrf.ROOT.glob("*/*/manifest.json"))
    files = [otrf.REVIEW / "otrf_metadata.json", *paths, *(p.with_name("events.jsonl") for p in paths)]
    try:
        return catalog(tuple((p, p.stat().st_mtime_ns) for p in files))
    except (OSError, ValueError):
        raise HTTPException(409, "Capture files changed or are incomplete. Verify the staged archives.")


def ledger(rows):
    raw = otrf.DECISIONS.read_bytes()
    try:
        decisions = {r["id"]: d for r, d in otrf.reviewed(rows.values(), otrf.DECISIONS)}
    except ValueError:
        raise HTTPException(409, "Review ledger mismatch. Stage the full corpus and check the decisions.")
    return decisions, hashlib.sha256(raw).hexdigest()


def provider():
    settings = get_settings()
    try:
        _, model = select_completer(settings)
    except NoModelConfigured:
        model = None
    return dict(provider=settings.llm_provider, model=model)


@router.get("")
def queue(user=Depends(get_current_user)):
    rows, _ = inventory()
    decisions, revision = ledger(rows) if rows else ({}, "")
    items = []
    for key, row in rows.items():
        item = {k: row[k] for k in ("id", "image", "host", "source", "recording_techniques",
                                    "flags", "indicator_matches")}
        items.append(dict(**item, status=decisions[key].status if key in decisions else "pending"))
    return dict(items=items, revision=revision, can_control=user.id == get_settings().evaluation_operator,
                **provider())


def lookup(key):
    rows, folders = inventory()
    if key not in rows:
        raise HTTPException(404, "Candidate unavailable. Refresh the queue.")
    row = rows[key]
    try:
        with SessionLocal() as db:
            _, events = otrf.evidence(db, folders[row["capture"]], row)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return rows, row, events


@router.get("/candidate/{key}")
def inspect(key: str, user=Depends(operator)):
    rows, row, events = lookup(key)
    decisions, revision = ledger(rows)
    return dict(**row, decision=decisions.get(key), events=events, revision=revision,
                risk=otrf.slice_risk(events))


class Change(BaseModel):
    revision: str
    status: Literal["pilot", "approved", "rejected"]
    reason: str = Field(min_length=12, max_length=1500)
    verdict: Literal["BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"] | None = None
    techniques: list[str] = Field(default_factory=list, max_length=30)
    accepted: list[str] = Field(default_factory=list, max_length=30)


@router.put("/candidate/{key}")
def decide(key: str, change: Change, user=Depends(operator)):
    rows, row, events = lookup(key)
    if change.status != "rejected" and otrf.slice_risk(events):
        raise HTTPException(422, "The evidence slice contains a possible secret or technique ID.")
    try:
        decision = otrf.Decision(id=key, reviewer=user.id, **change.model_dump(exclude={"revision"}))
        otrf.validate(row, decision)
    except ValueError as exc:
        raise HTTPException(422, str(exc) if not hasattr(exc, "errors") else "Check the decision fields.")
    with exclusive("write.lock"):
        current, revision = ledger(rows)
        if revision != change.revision:
            raise HTTPException(409, "The ledger changed. Reload before saving.")
        otrf.merge(current, [decision], otrf.DECISIONS)
    return decision


class Launch(BaseModel):
    revision: str
    cohort: Literal["pilot", "approved"]
    repeats: int = Field(ge=1, le=5)
    model: str


@router.get("/run")
def status(user=Depends(get_current_user)):
    path = directory() / "status.json"
    if not path.exists():
        return {"state": "idle"}
    job = json.loads(path.read_text())
    if job["state"] in ("starting", "running"):
        try:
            with exclusive("run.lock"):
                job = json.loads(path.read_text())
                if job["state"] in ("starting", "running"):
                    job.update(state="failed")
        except HTTPException:
            pass
    return job


@router.post("/run", status_code=202)
def launch(request: Launch, user=Depends(operator)):
    root = directory()
    with exclusive("run.lock") as lock, exclusive("write.lock"):
        rows, _ = inventory()
        decisions, revision = ledger(rows)
        count = sum(d.status == request.cohort for d in decisions.values())
        config = provider()
        if not count or not config["model"]:
            raise HTTPException(422, "Select a nonempty cohort and configure a provider.")
        if request.revision != revision or request.model != config["model"]:
            raise HTTPException(409, "Labels or model changed. Refresh before launching.")
        if status(user)["state"] in ("paused", "quota"):
            raise HTTPException(409, "Resume or cancel the current job first.")
        save(root / "snapshot.json", [d.model_dump() for d in decisions.values()])
        job = dict(id=uuid.uuid4().hex, state="starting", completed=0, total=count * request.repeats,
                   cohort=request.cohort, repeats=request.repeats, **config)
        return _start(root, job, lock)


def _start(root, job, lock):
    for marker in ("stop", "manual"):
        (root / marker).unlink(missing_ok=True)
    job.update(state="starting")
    job.pop("reset", None)
    job.pop("reason", None)
    save(root / "status.json", job)
    env = dict(os.environ, WARRANT_DATABASE_URL=f"sqlite:///{root / 'review.db'}")
    with (root / "runner.log").open("a") as log:
        subprocess.Popen([sys.executable, "-m", "backend.guardrail.review_job", str(root)],
                         env=env, stdout=log, stderr=log, start_new_session=True,
                         pass_fds=(lock.fileno(),))
    return job


@router.post("/run/{job_id}/{action}")
def control(job_id: str, action: Literal["stop", "pause", "resume", "retry"], user=Depends(operator)):
    root = directory()
    with exclusive("write.lock"):
        job = status(user)
        if job.get("id") != job_id:
            raise HTTPException(409, "This job is no longer current.")
        state = job["state"]
        if state in ("starting", "running") and action in ("stop", "pause"):
            (root / ("stop" if action == "stop" else "manual")).touch()
            return job
        with exclusive("run.lock") as lock:
            if action == "stop" and state in ("paused", "quota", "failed"):
                job.update(state="stopped")
                save(root / "status.json", job)
                return job
            if not ((action == "resume" and state in ("paused", "quota"))
                    or (action == "retry" and state == "failed")):
                raise HTTPException(409, "Action unavailable for the current job.")
            if job.get("reset", 0) > time.time():
                raise HTTPException(409, "Wait for the quota reset before resuming.")
            if any(job[k] != value for k, value in provider().items()):
                raise HTTPException(409, "Restore the original provider and model first.")
            return _start(root, job, lock)
