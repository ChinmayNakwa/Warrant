"""Stable experiment identities and telemetry-free model call measurements."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections import Counter
from pathlib import Path

from sqlalchemy import select

from backend.config import get_settings
from backend.guardrail.answer import AnswerError, parse_answer
from backend.llm import ModelError, TruncatedReply, response_metadata
from backend.models import Event

log = logging.getLogger("warrant.experiment")
HERE = Path(__file__).parent


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def files_digest(files):
    return digest({p.relative_to(HERE.parent).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in files})


def manifest(db, captures, scenarios, model, repeats, review, cohort):
    settings = get_settings()
    data = {}
    for name, capture_id in captures.items():
        keys = select(Event.dedupe_key).where(Event.capture_id == capture_id).order_by(Event.dedupe_key)
        data[name] = digest(list(db.scalars(keys)))
    params = {key: getattr(settings, key) for key in (
        "llm_provider", "max_slice_events", "slice_window_seconds", "repair_policy", "max_repairs",
        "max_reply_tokens", "llm_timeout_seconds", "ollama_num_ctx", "ollama_timeout_seconds",
    )}
    if settings.llm_provider == "ollama":
        params["endpoint_digest"] = digest(settings.ollama_base_url)
    config = dict(schema=1, model=model, repeats=repeats, self_review=review,
                  cohort=cohort or "standard", settings=params,
                  prompts=files_digest([HERE / f for f in ("prompt.py", "guard.py", "benchmark.py", "analyst.py", "techniques.py")]),
                  ontology=files_digest((HERE / "ontology").glob("*.ttl")),
                  pipeline=files_digest([*HERE.rglob("*.py"), *HERE.parent.glob("telemetry/*.py"),
                                         HERE.parent / "llm.py", HERE.parent / "requirements.txt"]),
                  datasets=data, scenarios=digest(scenarios))
    return {**config, "fingerprint": digest(config)}


def request_key(system, prompt):
    # Only normalize random fence identifiers. Preserve GUIDs and command data.
    canonical = re.sub(r"(?m)^(<<<(?:END_)?(?:UNTRUSTED_DATA|PREVIOUS_ANSWER) id=)[0-9a-f]{16}(>>>)$",
                       r"\1NONCE\2", prompt)
    canonical = re.sub(r"(?m)^(<<<(?:DRAFT|END) )[0-9a-f]{32}(>>>)$", r"\1NONCE\2", canonical)
    return digest([system, canonical])


def measure(request, system, prompt):
    start = time.monotonic()
    metadata = {}
    token = response_metadata.set(metadata)
    try:
        text = request(system, prompt)
        try:
            parse_answer(text)
            outcome = "ok"
        except AnswerError:
            outcome = "malformed"
        item = dict(text=text)
    except ModelError as exc:
        outcome = "truncated" if isinstance(exc, TruncatedReply) else "provider_error"
        item = dict(error=str(exc))
    finally:
        response_metadata.reset(token)
    metric = dict(**metadata, outcome=outcome, seconds=round(time.monotonic()-start, 6))
    log.info(json.dumps({"event": "model_call", **metric}, sort_keys=True))
    return dict(**item, **metric)


def reply(item):
    if item["outcome"] == "truncated":
        raise TruncatedReply()
    if "error" in item:
        raise ModelError(item["error"])
    return item["text"]


def summary(records):
    return dict(requests=len(records), outcomes=dict(Counter(r["outcome"] for r in records)),
                seconds=round(sum(r["seconds"] for r in records), 3),
                **{field: sum(r[field] for r in records if field in r)
                   if any(field in r for r in records) else None for field in ("input_tokens", "output_tokens")},
                calls=list(records))
