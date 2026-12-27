"""Run one frozen review cohort in an isolated, migrated SQLite database."""
import json
import logging
import sys
import time
from pathlib import Path

from backend.guardrail.live import Journal, quota, save


def run(root: Path):
    from alembic import command
    from alembic.config import Config
    from backend.config import get_settings
    from backend.guardrail.evaluation import SuspendEvaluation, run_evaluation
    from backend.llm import select_completer, ollama_unavailable

    path = root / "status.json"
    job = json.loads(path.read_text())
    checkpoint = root / job["id"]
    checkpoint.mkdir(exist_ok=True)

    def control():
        if (root / "stop").exists() or (root / "manual").exists():
            raise SuspendEvaluation()

    def progress(count):
        job.update(completed=max(job["completed"], count), state="running")
        save(path, job)
        control()

    try:
        settings = get_settings()
        if settings.database_url != f"sqlite:///{root / 'review.db'}":
            raise ValueError("Review database isolation failed")
        control()
        reset, _ = quota(checkpoint)
        if reset and reset > time.time():
            raise SuspendEvaluation()
        (checkpoint / "pause").unlink(missing_ok=True)
        command.upgrade(Config("alembic.ini"), "head")
        logging.getLogger("warrant.experiment").disabled = False
        logging.getLogger("warrant.experiment").setLevel(logging.INFO)
        journal = Journal(checkpoint, partial=False, control=control)
        journal.request, model = select_completer(settings, observe=journal.observe)
        if model != job["model"] or settings.llm_provider != job["provider"]:
            raise ValueError("Provider settings changed")
        if settings.llm_provider == "ollama" and ollama_unavailable(settings):
            raise ValueError("Ollama unavailable")
        progress(0)
        result = run_evaluation(journal, model=model, repeats=job["repeats"], journal=journal,
                                otrf_status=job["cohort"], otrf_ledger=root / "snapshot.json",
                                on_progress=progress)
        save(root.parent / f"results_review_{job['id']}.json", result)
        job.update(state="complete", failed=result["guardrail"]["failed_runs"])
    except SuspendEvaluation as exc:
        reset, _ = quota(checkpoint)
        if (root / "stop").exists():
            job.update(state="stopped")
        elif (root / "manual").exists():
            job.update(state="paused")
        elif reset:
            job.update(state="quota", reset=reset)
        else:
            job.update(state="failed", reason=str(exc) or "Provider refused the request.")
    except Exception:
        import traceback
        traceback.print_exc()
        job.update(state="failed")
    finally:
        save(path, job)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
