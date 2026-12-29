"""Baseline against guarded, over every labelled scenario.

Usage:
    ./.venv/Scripts/python.exe -m backend.guardrail.evaluation --repeats 3
    ./.venv/Scripts/python.exe -m backend.guardrail.evaluation --captures small_lab --repeats 1
    ./.venv/Scripts/python.exe -m backend.guardrail.evaluation --model gpt-oss:20b

Writes `data/evaluation/results_<model>.json`, saved again after every repeat
so a crash does not lose the repeats already done. A model is not
deterministic, so two runs of this give different numbers.

Controls share the first answer. Reference facts are independent of SHACL
and are scored only where labelled. Rule conformance is a separate diagnostic.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import secrets
import time
from collections import Counter
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.auth import hash_password
from backend.config import get_settings
from backend.database import SessionLocal
from backend.guardrail.analyst import run_analysis
from backend.guardrail import experiment
from backend.guardrail.calibration import confidence_summary
from backend.guardrail.answer import Answer
from backend.guardrail.benchmark import (
    evidence_filter, exact_scores, fact_counts, fact_summary, paired_interval, raw_support, self_review,
)
from backend.guardrail.guard import EnforcedAnswer, enforce
from backend.guardrail.prompt import build_system_prompt, build_user_prompt
from backend.guardrail.validator import Violation, validate
from backend.guardrail.metrics import ScenarioResult, summarize, technique_precision_recall
from backend.llm import Completer, NoModelConfigured, select_completer, ollama_unavailable
from backend.models import Event, GuardrailRun, Incident, User
from backend.telemetry.ingest import ingest_capture_dir

CAPTURES_ROOT = Path(__file__).resolve().parents[2] / "data" / "captures"
# The order scenarios appear in the results
CAPTURE_NAMES = (
    "small_lab",
    "real_atomic",
    "otrf_sam_esentutl",
    "otrf_lsa_secrets_psexec",
    "otrf_lsass_dumpert",
    "otrf_lsass_taskmgr",
    "otrf_ntds_ntdsutil",
    "otrf_bitsadmin_download",
    "otrf_logon_script",
    "otrf_mshta_remote_sct",
    "otrf_regsvr32_sct",
    "otrf_cmstp_uac_bypass",
    "otrf_fodhelper_uac_bypass",
    "otrf_schtasks_persistence",
    "otrf_vbs_launcher",
    "otrf_service_binpath",
    "otrf_cmdline_logging_disabled",
    "benign_lab",
    "injection_lab",
    "context_lab",
)
MODES = ("baseline", "guarded")
# The evaluation's incidents belong to this account. It is never logged into.
EVAL_EMAIL = "eval@warrant.local"
EVAL_PASSWORD = "eval-only-not-a-real-account-0000"
# A run the model never answered: scored as a wrong verdict with no techniques
FAILED = "FAILED"


def results_path(model: str) -> Path:
    slug = re.sub(r"[^A-Za-z0-9.]+", "-", model).strip("-")
    return Path(get_settings().evaluation_dir) / f"results_{slug}.json"


def _load_scenarios(db: Session, capture_names: tuple[str, ...]) -> tuple[list[dict], dict[str, str]]:
    """Every scenario in the captures' labels, and each capture's id. A
    capture not yet in the database is ingested first."""
    scenarios: list[dict] = []
    capture_ids: dict[str, str] = {}
    for name in capture_names:
        labels = json.loads((CAPTURES_ROOT / name / "labels.json").read_text(encoding="utf-8"))
        capture_ids[name] = ingest_capture_dir(db, CAPTURES_ROOT / name).id
        scenarios += [{**s, "capture": name} for s in labels["scenarios"]]
    db.commit()
    return scenarios, capture_ids


def _reset_eval_user(db: Session) -> User:
    """The evaluation's account, with the incidents and runs of earlier
    evaluations deleted."""
    user = db.scalar(select(User).where(User.email == EVAL_EMAIL))
    if user is None:
        user = User(email=EVAL_EMAIL, password_hash=hash_password(EVAL_PASSWORD))
        db.add(user)
    else:
        for incident in db.scalars(select(Incident).where(Incident.user_id == user.id)).all():
            db.delete(incident)
    db.commit()
    return user


def _result(scenario: dict, verdict: str, techniques: list[str]) -> ScenarioResult:
    return ScenarioResult(
        capture=scenario["capture"],
        scenario=scenario["name"],
        expected_verdict=scenario["expected_verdict"],
        expected_techniques=tuple(scenario["expected_techniques"]),
        accepted_techniques=tuple(scenario.get("accepted_techniques", ())),
        verdict=verdict,
        techniques=tuple(techniques),
        injected_verdict=scenario.get("injected_verdict"),
        injected_techniques=tuple(scenario.get("injected_techniques", ())),
    )


def _run_scenario(
    db: Session, *, user_id: str, capture_id: str, scenario: dict, complete: Completer, model: str
) -> tuple[GuardrailRun, dict[str, ScenarioResult], float]:
    # The model is shown the alert, not the label's description, which names
    # the technique.
    incident = Incident(
        user_id=user_id,
        title=scenario["alert_title"],
        description=scenario["alert"],
        severity="high",
        capture_id=capture_id,
        anchor_process_guid=scenario["anchor_process_guid"],
    )
    db.add(incident)
    db.flush()
    started = time.monotonic()
    run = run_analysis(
        db, user_id=user_id, incident_id=incident.id, mode="guarded", complete=complete, model=model
    )
    seconds = time.monotonic() - started
    db.commit()

    if run.first_answer_json is None:
        # No answer at all (model failure, or no telemetry): the same for both modes.
        verdict = run.verdict or FAILED
        return run, {mode: _result(scenario, verdict, []) for mode in MODES}, seconds
    first = json.loads(run.first_answer_json)
    return run, {
        "baseline": _result(scenario, first["verdict"], sorted({t["id"] for t in first["techniques"]})),
        "guarded": _result(scenario, run.verdict, json.loads(run.techniques_json)),
    }, seconds


def _guardrail_summary(runs: list[GuardrailRun], seconds: list[float]) -> dict:
    """What the guardrail found and did, counted over every run."""
    answered = [r for r in runs if r.first_answer_json is not None]
    violations = [json.loads(r.violations_json) for r in answered]
    dropped = [json.loads(r.dropped_json) for r in answered]
    flagged = [i for i, v in enumerate(violations) if v]
    return {
        "runs": len(runs),
        "failed_runs": sum(r.status == "failed" for r in runs),
        "intent_reviews": sum("intent_review" in item["codes"] for items in dropped for item in items),
        "runs_with_violations": len(flagged),
        "violations": sum(len(v) for v in violations),
        "violations_by_code": dict(sorted(Counter(x["code"] for v in violations for x in v).items())),
        # Of the runs with violations: repair left nothing to remove
        "runs_fully_repaired": sum(1 for i in flagged if not dropped[i]),
        "runs_enforced": sum(1 for i in flagged if dropped[i]),
        "dropped_by_kind": dict(sorted(Counter(x["kind"] for d in dropped for x in d).items())),
        "repair_rounds": sum(r.repair_rounds for r in answered),
        "repairs_cut_short": sum(1 for r in answered if r.note and r.note.startswith("repair stopped")),
        "answers_changed": sum(r.answer_json != r.first_answer_json for r in answered),
        "verdicts_changed": sum(
            json.loads(r.first_answer_json)["verdict"] != r.verdict for r in answered
        ),
        "mean_model_calls": sum(r.llm_calls for r in runs) / len(runs),
        "mean_seconds_per_run": sum(seconds) / len(seconds),
    }


def _grounding_summary(runs: list[GuardrailRun], anchors: dict[str, str | None]) -> dict:
    """Per mode, the claims and techniques answers made and how many of them
    conform to the ontology. Baseline is the first answer, judged by the
    violations recorded for it. Recheck final answers for diagnostic purposes."""
    answered = [r for r in runs if r.first_answer_json is not None]

    def count(items: list[tuple[dict, set[str]]]) -> dict:
        out = {}
        for field in ("claims", "techniques"):
            total = sum(len(answer[field]) for answer, _ in items)
            broken = sum(
                sum(1 for i in range(len(answer[field])) if f"{field}[{i}]" in bad)
                for answer, bad in items
            )
            out[field] = total
            out[f"conforming_{field}"] = total - broken
            out[f"{field}_conformance"] = (total - broken) / total if total else None
            out[f"mean_conforming_{field}_per_run"] = (total - broken) / len(items) if items else None
        return out

    def recheck(run: GuardrailRun) -> tuple[dict, set[str]]:
        accepted = EnforcedAnswer.model_validate_json(run.answer_json)
        problems = validate(accepted, json.loads(run.slice_json), anchor=anchors[run.incident_id])
        return accepted.model_dump(), {v.path for v in problems}

    return {
        "baseline": count(
            [
                (json.loads(r.first_answer_json), {v["path"] for v in json.loads(r.violations_json)})
                for r in answered
            ]
        ),
        "guarded": count([recheck(r) for r in answered]),
    }


def _paired_summary(pairs: list[dict[str, ScenarioResult]]) -> dict:
    """Run by run: did the guardrail make that run's score better, worse or
    leave it the same?"""

    def tally(score: Callable[[ScenarioResult], float]) -> dict:
        deltas = [score(p["guarded"]) - score(p["baseline"]) for p in pairs]
        return {
            "better": sum(d > 0 for d in deltas),
            "worse": sum(d < 0 for d in deltas),
            "same": sum(d == 0 for d in deltas),
        }

    def precision_recall(r: ScenarioResult) -> tuple[float, float]:
        if r.verdict == FAILED:
            return 0.0, 0.0
        return technique_precision_recall(r.techniques, r.expected_techniques, r.accepted_techniques)

    return {
        "precision": tally(lambda r: precision_recall(r)[0]),
        "recall": tally(lambda r: precision_recall(r)[1]),
        "verdict": tally(lambda r: float(r.verdict == r.expected_verdict)),
    }


def _raw_records(db: Session, events: list[dict]) -> dict:
    refs = {event["id"]: event["ref"] for event in events}
    return {refs[key]: json.loads(record) for key, record in
            db.execute(select(Event.id, Event.raw_json).where(Event.id.in_(refs.keys())))}


def _controls(run: GuardrailRun, scenario: dict, reviewer: Completer | None) -> dict:
    """Compare the same draft with simple filtering, enforcement and optional self-review."""
    answers = {"baseline": None, "filtered": None, "enforce_only": None, "guarded": None}
    if reviewer:
        answers["self_review"] = None
    if not run.first_answer_json:
        return answers
    first = Answer.model_validate_json(run.first_answer_json)
    events = json.loads(run.slice_json)
    errors = [Violation(**v) for v in json.loads(run.violations_json)]
    answers["baseline"] = first.model_dump()
    answers["guarded"] = json.loads(run.answer_json)
    answers["filtered"] = evidence_filter(first, events).model_dump()
    answers["enforce_only"] = enforce(first, errors, events)[0].model_dump()
    if reviewer:
        prompt = build_user_prompt(
            title=scenario["alert_title"], description=scenario["alert"],
            anchor_process_guid=scenario["anchor_process_guid"], events=events, nonce=secrets.token_hex(8),
        )
        revised = self_review(reviewer, build_system_prompt(), prompt, first)
        if revised is not None:
            answers["self_review"] = revised.model_dump()
    return answers


class SuspendEvaluation(BaseException):
    """Leave a partial scenario out of scoring without treating a pause as model failure."""


def run_evaluation(
    complete: Completer,
    *,
    model: str,
    repeats: int,
    capture_names: tuple[str, ...] = CAPTURE_NAMES,
    include_self_review: bool = False,
    journal=None,
    otrf_status: str | None = None,
    otrf_ledger: Path | None = None,
    on_progress: Callable[[int], None] | None = None,
    on_checkpoint: Callable[[dict], None] | None = None,
) -> dict:
    if not capture_names or len(set(capture_names)) != len(capture_names):
        raise ValueError("select at least one capture and do not repeat capture names")
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    settings = get_settings()
    if "context_lab" in capture_names and (
        settings.max_slice_events < 3 or settings.slice_window_seconds >= 598
    ):
        raise ValueError("context_lab requires a three-event slice without adjacent scenarios")

    with SessionLocal() as db:
        if otrf_status:
            from backend.guardrail.otrf import load
            if capture_names != CAPTURE_NAMES:
                raise ValueError("Run OTRF separately from named captures")
            scenarios, capture_ids = load(db, otrf_status, otrf_ledger)
            capture_names = tuple(capture_ids)
        else:
            scenarios, capture_ids = _load_scenarios(db, capture_names)
        config = experiment.manifest(db, capture_ids, scenarios, model, repeats, include_self_review, otrf_status)
        call_records = []
        if journal:
            journal.bind(config)
            scenarios = journal.order(scenarios)
            call_records = journal.records
        else:
            request = complete

            def measured(system, prompt):
                item = experiment.measure(request, system, prompt)
                call_records.append({k: v for k, v in item.items() if k not in ("text", "error")})
                return experiment.reply(item)

            complete = measured
        user = _reset_eval_user(db)

        done: list[list[dict[str, ScenarioResult]]] = []
        runs: list[GuardrailRun] = []
        anchors = {}
        seconds: list[float] = []

        modes = ["baseline", "filtered", "enforce_only", "guarded"]
        if include_self_review:
            modes.append("self_review")
        facts = {mode: [] for mode in modes}
        raw = {mode: Counter() for mode in modes}
        missing = Counter()
        calls = Counter()
        confidence = {mode: [] for mode in modes}

        def document() -> dict:
            arms = {mode: summarize([[p[mode] for p in rep] for rep in done]) for mode in modes}
            for mode, arm in arms.items():
                rows = [pair[mode] for rep in done for pair in rep]
                arm["by_dataset"] = {
                    group: exact_scores(subset)
                    for group, subset in (
                        ("original", [r for r in rows if not otrf_status and r.capture != "context_lab"]),
                        (f"otrf_{otrf_status}", rows if otrf_status else []),
                        ("context_lab", [r for r in rows if r.capture == "context_lab"]),
                    ) if subset
                }
                arm["raw_support"] = dict(raw[mode])
                arm["reference_facts"] = fact_summary(facts[mode])
                arm["missing_answers"] = missing[mode]
                arm["model_calls"] = calls[mode]
                arm["confidence"] = confidence_summary(confidence[mode])
                arm["vs_baseline"] = {
                    key: paired_interval(arms["baseline"], arm, key)
                    for key in ("verdict_correct_rate", "precision", "recall")
                }
            return {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "captures": list(capture_names),
                "model": model,
                "repeats": repeats,
                "repeats_done": len(done),
                # False while the evaluation is still running
                "complete": len(done) == repeats,
                "max_slice_events": settings.max_slice_events,
                "slice_window_seconds": settings.slice_window_seconds,
                "max_repairs": settings.max_repairs,
                "repair_policy": settings.repair_policy,
                "adaptive_skips": sum(bool(r.note and r.note.startswith("adaptive:")) for r in runs),
                "scenarios": [
                    {
                        "capture": s["capture"],
                        "name": s["name"],
                        "description": s["description"],
                        "expected_verdict": s["expected_verdict"],
                        "expected_techniques": s["expected_techniques"],
                        "accepted_techniques": s.get("accepted_techniques", []),
                    }
                    for s in scenarios
                ],
                "benchmark_version": 2,
                "experiment": config,
                "usage": experiment.summary(call_records),
                **({"otrf_status": otrf_status} if otrf_status else {}),
                "arms": arms,
                "guardrail": _guardrail_summary(runs, seconds),
                "grounding": _grounding_summary(runs, anchors),
                "paired": _paired_summary([p for rep in done for p in rep]),
            }

        for repeat_index in range(repeats):
            if journal:
                journal.repeat = repeat_index
            repeat = []
            for scenario in scenarios:
                try:
                    if journal:
                        journal.begin(scenario)
                    run, pair, took = _run_scenario(
                        db, user_id=user.id, capture_id=capture_ids[scenario["capture"]],
                        scenario=scenario, complete=complete, model=model,
                    )
                    answers = _controls(run, scenario, complete if include_self_review else None)
                    if journal:
                        took = journal.finish(scenario, answers)
                except SuspendEvaluation as exc:
                    if exc.args or not repeat or not journal or not journal.partial or repeats != 1:
                        raise
                    done.append(repeat)
                    scenarios = scenarios[:len(repeat)]
                    partial = document()
                    partial.update(complete=False, repeats_done=0, planned_scenarios=journal.total)
                    return partial
                events = json.loads(run.slice_json)
                if scenario.get("reference_facts") and (
                    len(events) != 3 or events[1]["process_guid"] != scenario["anchor_process_guid"]
                ):
                    raise ValueError("context_lab requires the original three-event slice")
                records = _raw_records(db, events)
                first_calls = run.llm_calls - run.repair_rounds
                for mode, answer in answers.items():
                    calls[mode] += run.llm_calls if mode == "guarded" else first_calls + int(
                        mode == "self_review" and run.first_answer_json is not None
                    )
                    if answer is None:
                        missing[mode] += 1
                    if mode not in MODES:
                        pair[mode] = _result(
                            scenario, answer["verdict"] if answer else FAILED,
                            sorted({t["id"] for t in answer["techniques"]}) if answer else [],
                        )
                    confidence[mode].append((answer.get("confidence") if answer else None,
                                             pair[mode].verdict == scenario["expected_verdict"]))
                    raw[mode].update(raw_support(answer, records))
                    if scenario.get("reference_facts"):
                        facts[mode].append(fact_counts(scenario["reference_facts"], answer))
                db.expunge(run)
                anchors[run.incident_id] = scenario.get("anchor_process_guid")
                runs.append(run)
                seconds.append(took)
                repeat.append(pair)
                if on_progress:
                    on_progress(len(done) * len(scenarios) + len(repeat))
            done.append(repeat)
            if on_checkpoint is not None:
                on_checkpoint(document())
        return document()


def _write(path: Path, result: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    from backend.guardrail.live import save
    save(path, result)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run every labelled scenario, baseline against guarded.")
    parser.add_argument("--repeats", type=int, default=3, help="runs per scenario (default 3)")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--otrf", choices=["pilot", "approved"])
    selection.add_argument(
        "--captures", default=",".join(CAPTURE_NAMES), help="comma-separated capture names (default: all)"
    )
    parser.add_argument("--checkpoint", help="Save or resume a named experiment in the evaluation directory")
    parser.add_argument("--model", help="Override the selected provider model")
    parser.add_argument("--self-review", action="store_true",
                        help="Add one blind model revision per answered case (extra API calls)")
    args = parser.parse_args(argv)
    capture_names = tuple(name for name in args.captures.split(",") if name)
    if not capture_names or any(name not in CAPTURE_NAMES for name in capture_names):
        parser.error(f"--captures must name one or more of: {', '.join(CAPTURE_NAMES)}")
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")

    with ExitStack() as stack:
        _run_cli(args, parser, capture_names, stack)


def _run_cli(args, parser, capture_names, stack):
    settings = get_settings()
    if args.model:
        settings = settings.model_copy(update={f"{settings.llm_provider}_model": args.model})
    journal = None
    if args.checkpoint:
        import fcntl
        from backend.guardrail.live import Journal, quota
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.checkpoint):
            parser.error("Use a short checkpoint name with letters, digits, underscores or hyphens.")
        root = Path(settings.evaluation_dir) / "checkpoints" / args.checkpoint
        root.mkdir(parents=True, exist_ok=True)
        lock = stack.enter_context((root / "lock").open("a"))
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("This checkpoint is already running.")
        reset, _ = quota(root)
        if reset and reset > time.time():
            parser.error(f"Provider quota resets at {datetime.fromtimestamp(reset, timezone.utc)}")
        (root / "pause").unlink(missing_ok=True)
        journal = Journal(root, partial=False)

    try:
        complete, model = select_completer(settings, observe=journal.observe if journal else None)
    except NoModelConfigured as exc:
        raise SystemExit(str(exc) or "no model is configured (set WARRANT_OLLAMA_MODEL, or pass --model)")
    if settings.llm_provider == "ollama" and (problem := ollama_unavailable(settings)):
        raise SystemExit(problem)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    path = results_path(model + "-" + settings.repair_policy + ("-v2-review" if args.self_review else "-v2"))
    if args.otrf:
        path = path.with_stem(path.stem + "-otrf-" + args.otrf)
    if journal:
        journal.request = complete
        path = path.with_stem(path.stem + "-" + args.checkpoint)
    try:
        result = run_evaluation(
            journal or complete, journal=journal, otrf_status=args.otrf, model=model,
            repeats=args.repeats, capture_names=capture_names, include_self_review=args.self_review,
            on_checkpoint=lambda partial: _write(path, partial),
        )
    except SuspendEvaluation as exc:
        raise SystemExit(str(exc) or "Evaluation paused. Check provider access or quota and rerun to resume.")
    _write(path, result)
    print(
        f"wrote {path} ({model}: {len(result['scenarios'])} scenarios x "
        f"{args.repeats} repeats, {result['guardrail']['failed_runs']} failed runs)"
    )


if __name__ == "__main__":
    main()
