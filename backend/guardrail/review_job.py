"""Run one frozen review cohort in an isolated, migrated SQLite database."""
import json
import sys
from pathlib import Path

from backend.guardrail.live import save


def run(root: Path):
    from alembic import command
    from alembic.config import Config
    from backend.config import get_settings
    from backend.guardrail.evaluation import SuspendEvaluation, run_evaluation
    from backend.llm import select_completer, ollama_unavailable

    path = root / "status.json"
    job = json.loads(path.read_text())
    stop = root / "stop"

    def progress(count):
        job.update(completed=count, state="running")
        save(path, job)

    def request(system, prompt):
        if stop.exists():
            raise SuspendEvaluation
        return complete(system, prompt)

    try:
        settings = get_settings()
        if settings.database_url != f"sqlite:///{root / 'review.db'}":
            raise ValueError("Review database isolation failed")
        command.upgrade(Config("alembic.ini"), "head")
        complete, model = select_completer(settings)
        if model != job["model"] or settings.llm_provider != job["provider"]:
            raise ValueError("Provider settings changed")
        if settings.llm_provider == "ollama" and ollama_unavailable(settings):
            raise ValueError("Ollama unavailable")
        progress(0)
        result = run_evaluation(request, model=model, repeats=job["repeats"],
                                otrf_status=job["cohort"], otrf_ledger=root / "snapshot.json",
                                on_progress=progress)
        save(root.parent / f"results_review_{job['id']}.json", result)
        job.update(state="complete", failed=result["guardrail"]["failed_runs"])
    except SuspendEvaluation:
        job.update(state="stopped")
    except Exception:
        import traceback
        traceback.print_exc()
        job.update(state="failed")
    finally:
        save(path, job)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
