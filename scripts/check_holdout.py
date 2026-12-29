"""Offline sensitivity check on provisional OTRF anchors. No model or network."""
import json
import os
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    with TemporaryDirectory() as directory:
        os.environ["WARRANT_DATABASE_URL"] = f"sqlite:///{directory}/local.db"
        from alembic import command
        from alembic.config import Config
        from backend.database import SessionLocal
        from backend.guardrail.answer import Answer
        from backend.guardrail.calibration import calibrate
        from backend.guardrail.otrf import ROOT, REVIEW, candidates, evidence, reviewed, slice_risk

        command.upgrade(Config("alembic.ini"), "head")
        rows = list(candidates())
        used = {row["source"] for ledger in ("controls", "decisions")
                for row, _ in reviewed(rows, REVIEW / f"otrf_{ledger}.json")}
        used.update(json.loads(path.read_text()).get("source", {}).get("path")
                    for path in Path("data/captures").glob("*/manifest.json"))
        folders = {p.parent.name: p.parent for p in ROOT.glob("*/*/manifest.json")}
        counts = Counter()
        with SessionLocal() as db:
            for row, label in reviewed(rows, REVIEW / "otrf_holdout.json"):
                if row["source"] in used:
                    raise ValueError("Holdout recording overlaps another case")
                used.add(row["source"])
                _, events = evidence(db, folders[row["capture"]], row)
                if slice_risk(events):
                    raise ValueError("Potential leakage in holdout")
                # Stress the policy alone with opposite starting verdicts.
                # These inputs are hypothetical and do not pass through the LLM.
                for verdict in ("BENIGN", "MALICIOUS"):
                    answer = Answer(verdict=verdict, confidence=1.0)
                    result, _ = calibrate(answer, events, row["anchor_process_guid"])
                    counts[label.verdict, verdict, result.verdict] += 1
        for (expected, before, after), n in sorted(counts.items()):
            print(f"Label {expected} | input {before} | output {after} | {n} cases")


if __name__ == "__main__":
    main()
