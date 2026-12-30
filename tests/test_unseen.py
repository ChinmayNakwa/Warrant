import json
from pathlib import Path

import pytest

from backend.guardrail.otrf import Decision
from scripts.check_unseen import ensure_disjoint, process_ids


def test_frozen_unseen_ids_and_labels():
    root = Path("data/review")
    cases = [Decision.model_validate(row) for row in json.loads((root / "otrf_unseen.json").read_text())]
    prior = {row["id"] for ledger in ("decisions", "controls", "holdout")
             for row in json.loads((root / f"otrf_{ledger}.json").read_text())}
    assert len(cases) == len({case.id for case in cases} - prior) == 8
    assert {case.verdict for case in cases} == {"BENIGN", "MALICIOUS", "SUSPICIOUS"}
    assert all(case.status == "pilot" for case in cases)


def test_reject_duplicate_recordings_even_after_rename():
    a = dict(path="a", zip_sha256="first")
    b = dict(path="b", zip_sha256="second")
    ensure_disjoint([a, a], [b])
    for duplicate in (a, dict(a, path="renamed"), dict(a, zip_sha256="changed"), {}):
        with pytest.raises(ValueError):
            ensure_disjoint([a], [duplicate])
    with pytest.raises(ValueError):
        ensure_disjoint([a], [b, b])


def test_legacy_ids_ignore_case_and_missing_fields(tmp_path):
    (tmp_path / "events.jsonl").write_text(
        '{"EventData":{"ProcessGuid":"ABC"}}\n{"EventData":{}}\n')
    assert set(process_ids(tmp_path)) == {"abc"}
