"""Run a named cohort on free Nemotron, resuming verified replies across quota windows."""
import argparse
import fcntl
import os
import re
import time
from datetime import datetime
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", choices=["default", "pilot", "controls", "unseen"])
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument("--key", choices=["primary", "secondary"], default="primary")
    args = parser.parse_args()
    if not re.fullmatch("[A-Za-z0-9_-]{1,64}", args.checkpoint):
        parser.error("Invalid checkpoint name")
    from dotenv import dotenv_values

    key_name = "WARRANT_OPENROUTER_API_KEY" + ("_2" if args.key == "secondary" else "")
    key = os.environ.get(key_name, dotenv_values(".env").get(key_name))
    if not key:
        parser.error(f"Configure {key_name} first")
    name = f"nemotron-{args.checkpoint}-{args.cohort}"
    root = Path("data/evaluation/checkpoints").resolve() / name
    root.mkdir(parents=True, exist_ok=True)
    os.environ.update(WARRANT_DATABASE_URL=f"sqlite:///{root / 'run.db'}", WARRANT_REPAIR_POLICY="selective",
                      WARRANT_LLM_PROVIDER="openrouter", WARRANT_OPENROUTER_API_KEY=key,
                      WARRANT_OPENROUTER_MODEL="nvidia/nemotron-3.5-super-vl:free")

    from alembic import command
    from alembic.config import Config
    from backend.config import get_settings
    from backend.guardrail.evaluation import run_evaluation, SuspendEvaluation
    from backend.guardrail.live import Journal, MODEL, quota, save
    from backend.llm import select_completer

    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal = Journal(root, partial=False)
        journal.request, model = select_completer(get_settings(), observe=journal.observe)
        if model != MODEL or not model.endswith(":free"):
            parser.error("Expected the pinned free Nemotron endpoint")
        reset, _ = quota(root)
        if reset and reset > time.time():
            parser.error(f"Quota resets at {datetime.fromtimestamp(reset)}")
        (root / "pause").unlink(missing_ok=True)
        command.upgrade(Config("alembic.ini"), "head")
        ledger = None
        if args.cohort == "controls":
            ledger = Path(f"data/review/otrf_{args.cohort}.json")
        elif args.cohort == "unseen":
            from scripts.check_unseen import check
            ledger, _ = check()
        try:
            result = run_evaluation(
                journal, model=model, journal=journal, repeats=1,
                otrf_status=None if args.cohort == "default" else "pilot", otrf_ledger=ledger,
                on_progress=lambda i: print(f"{args.cohort} {i}/{journal.total}", flush=True),
            )
        except SuspendEvaluation as exc:
            raise SystemExit(str(exc) or "Paused. Check provider access and quota before resuming.")
        result["cohort"] = args.cohort
        save(root.parent.parent / f"results_{name}.json", result)


if __name__ == "__main__":
    main()
