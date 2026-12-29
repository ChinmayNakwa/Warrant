"""Compare a new verdict policy on identical saved single-pass model replies."""
import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Private Phase 1.9 checkpoint directory")
    parser.add_argument("--cohort", choices=("default", "pilot", "controls"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source = args.source
    original = json.loads((source / "experiment.json").read_text())
    with TemporaryDirectory() as directory:
        root = Path(directory)
        os.environ.update(WARRANT_DATABASE_URL=f"sqlite:///{root / 'replay.db'}",
                          WARRANT_REPAIR_POLICY=original["settings"]["repair_policy"])
        from alembic import command
        from alembic.config import Config
        from backend.guardrail.live import Journal, save
        from backend.guardrail.evaluation import run_evaluation, SuspendEvaluation

        class Replay(Journal):
            def bind(self, config):
                # Code fingerprints change. Each actual request must still match
                # the original prompt hash, slot and stage in Journal.__call__.
                for field in ("schema", "model", "settings", "datasets", "scenarios",
                              "ontology", "cohort", "repeats", "self_review"):
                    if config[field] != original[field]:
                        raise ValueError(f"Changed experiment field: {field}")
                super().bind(config)

            def begin(self, scenario):
                super().begin(scenario)
                self.calls = json.loads((source / self.log.name).read_text())

            def finish(self, scenario, answers):
                saved = json.loads((source / self.file.name).read_text())
                if saved["name"] != scenario["name"] or saved["answers"]["baseline"] != answers["baseline"]:
                    raise ValueError("Draft changed during replay")
                return super().finish(scenario, answers)

        def offline(*args):
            raise SuspendEvaluation("Missing checkpoint response")

        if args.out.exists():
            parser.error("Choose an unused report path")
        command.upgrade(Config("alembic.ini"), "head")
        journal = Replay(root, partial=False)
        journal.request = offline
        result = run_evaluation(
            journal, model=original["model"], repeats=1, journal=journal,
            otrf_status=None if args.cohort == "default" else "pilot",
            otrf_ledger=Path("data/review/otrf_controls.json") if args.cohort == "controls" else None,
        )
        result.update(cohort=args.cohort, replayed_from=source.name, replay_type="calibration")
        save(args.out, result)


if __name__ == "__main__":
    main()
