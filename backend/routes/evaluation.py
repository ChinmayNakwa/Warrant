"""GET /api/evaluation/results - the evaluation's results files, as written.

Each file is one model's run of `backend.guardrail.evaluation`. The numbers
are not user-owned, so any signed-in user may read them.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends

from backend.auth import get_current_user
from backend.config import get_settings
from backend.models import User

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])


@router.get("/results")
def get_evaluation_results(user: User = Depends(get_current_user)) -> dict:
    results: list[dict] = []
    for path in sorted(Path(get_settings().evaluation_dir).glob("results_*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            # A running evaluation rewrites its file after every repeat, so a
            # read can land mid-write. The next request sees the finished file.
            continue
        if isinstance(document, dict):
            results.append(document)
    return {"results": results}


@router.get("/live")
def live_status(user: User = Depends(get_current_user)) -> dict:
    from backend.guardrail.live import status
    settings = get_settings()
    return {**status(Path(settings.evaluation_dir) / "live"),
            "can_control": bool(settings.evaluation_operator and settings.evaluation_operator == user.id)}


@router.post("/live/{action}")
def control_live(action: str, user: User = Depends(get_current_user)) -> dict:
    import subprocess
    import sys

    from fastapi import HTTPException

    settings = get_settings()
    if not settings.evaluation_operator or settings.evaluation_operator != user.id:
        raise HTTPException(403, "Evaluation operator access required.")
    root = Path(settings.evaluation_dir) / "live"
    if action not in ("pause", "resume") or not root.exists():
        raise HTTPException(404, "No matching evaluation control.")
    marker = root / "manual"
    if action == "pause":
        marker.touch()
    else:
        if live_status(user).get("active"):
            raise HTTPException(409, "Wait for the current request to finish.")
        marker.unlink(missing_ok=True)
        if live_status(user)["state"] == "ready":
            with (root / "runner.log").open("a") as log:
                subprocess.Popen([sys.executable, "-m", "backend.guardrail.live", "resume"],
                                 stdout=log, stderr=log, start_new_session=True)
    return live_status(user)
