"""Offline generation and review of process-anchored OTRF cases."""
import argparse
import hashlib
import json
import ntpath
import re
import tempfile
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.config import get_settings
from backend.guardrail.ontology import indicators, observable_kinds, platforms, replacement_for
from backend.guardrail.slicer import build_slice
from backend.telemetry.ingest import ingest_capture_dir

DATA = Path(__file__).resolve().parents[2] / "data"
ROOT = DATA / "otrf/hosts"
REVIEW = DATA / "review"
DECISIONS = REVIEW / "otrf_decisions.json"


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str
    status: Literal["pilot", "approved", "rejected"]
    reviewer: str = Field(min_length=1)
    reason: str = Field(min_length=12)
    verdict: Literal["BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"] | None = None
    techniques: list[str] = Field(default_factory=list)
    accepted: list[str] = Field(default_factory=list)


def candidates(root=ROOT, metadata=REVIEW / "otrf_metadata.json"):
    index = json.loads(metadata.read_text(encoding="utf-8"))
    for path in sorted(root.glob("*/*/manifest.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        source = manifest["source"]
        raw = (path.parent / "events.jsonl").read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if (digest != manifest["events_sha256"] or manifest["name"] != path.parent.name
                or source["commit"] != index["commit"]):
            raise ValueError(f"Stale or mismatched capture {path}")
        mappings = index["sources"].get(source["path"], [])
        proposed = sorted({replacement_for(t) or t for m in mappings for t in m["techniques"]})
        starts = {}
        activity = {}
        for line in raw.splitlines():
            record = json.loads(line)
            event = record["EventData"]
            if record["System"]["Computer"] != manifest["host"]:
                raise ValueError(f"Host mismatch in {path}")
            guid = event.get("ProcessGuid") or event.get("SourceProcessGuid") or event.get("SourceProcessGUID")
            if not guid:
                continue
            kind = record["System"]["EventID"]
            activity.setdefault(guid, Counter())[str(kind)] += 1
            if kind == 1 and event.get("Image"):
                starts[guid] = event
        for guid, event in starts.items():
            if activity[guid]["1"] != 1:
                continue
            image = ntpath.basename(event["Image"])
            row = dict(capture=manifest["name"], host=manifest["host"], source=source["path"],
                       commit=index["commit"], events_sha256=digest, metadata=mappings,
                       anchor_process_guid=guid, image=image, time=event["UtcTime"],
                       command=event.get("CommandLine") or "", activity=dict(activity[guid]),
                       recording_techniques=proposed)
            key = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:24]
            yield {"id": key, **row}


def findings(row):
    """Triage hints, never evidence of intent. No match is inferred from a filename alone."""
    text = (row["image"] + " " + row["command"]).lower()
    flags = []
    if not row["recording_techniques"]:
        flags.append("missing_mapping")
    if not row["command"].strip():
        flags.append("missing_command")
    if re.search(r"(?<![a-z0-9])t[0-9]{4}(?![0-9])", text):
        flags.append("technique_id_in_telemetry")
    if re.search(r"/(?:rc4|password|pass):|net(?:.exe)? user /add", text):
        flags.append("possible_secret")
    hits = []
    for t in row["recording_techniques"]:
        if "Windows" not in platforms(t) or "process" not in observable_kinds(t):
            flags.append("incompatible:" + t)
        elif not indicators(t):
            flags.append("manual_evidence_check:" + t)
        elif any(i.lower() in text for i in indicators(t)):
            hits.append(t)
        else:
            flags.append("missing_indicator:" + t)
    return {"indicator_matches": hits, "flags": flags}


def validate(row, decision):
    if decision.status == "rejected":
        return
    if {"technique_id_in_telemetry", "possible_secret"}.intersection(findings(row)["flags"]):
        raise ValueError("Potential leakage in anchor telemetry")
    required = decision.techniques
    all_ids = required + decision.accepted
    if not decision.verdict or len(set(all_ids)) != len(all_ids):
        raise ValueError("Missing verdict or repeated technique")
    if decision.verdict == "MALICIOUS" and not required:
        raise ValueError("Malicious cases need evidence of a technique")
    if decision.verdict in ("BENIGN", "INSUFFICIENT_EVIDENCE") and all_ids:
        raise ValueError("Unexpected technique for negative case")
    text = (row["image"] + " " + row["command"]).lower()
    for technique in all_ids:
        if "Windows" not in platforms(technique) or replacement_for(technique):
            raise ValueError(f"Unknown, retired or incompatible technique {technique}")
    for technique in required:
        if technique not in row["recording_techniques"]:
            raise ValueError(f"{technique} absent from OTRF mapping")
        if "process" not in observable_kinds(technique) or (
            indicators(technique) and not any(i.lower() in text for i in indicators(technique))
        ):
            raise ValueError(f"Unsupported by process evidence: {technique}")


def reviewed(rows, path=DECISIONS, *, partial=False):
    by_id = {r["id"]: r for r in rows}
    seen = set()
    selected = []
    for entry in json.loads(path.read_text(encoding="utf-8")):
        decision = Decision.model_validate(entry)
        if partial and decision.id not in by_id:
            continue
        if decision.id in seen or decision.id not in by_id:
            raise ValueError(f"Duplicate or stale decision {decision.id}")
        seen.add(decision.id)
        row = by_id[decision.id]
        validate(row, decision)
        selected.append((row, decision))
    return selected


def apply_batch(rows, batch, path=DECISIONS):
    """Merge explicit decisions after checking the entire proposed set."""
    current = {r["id"]: d for r, d in reviewed(rows, path)}
    changes = reviewed(rows, batch)
    merge(current, [d for _, d in changes], path)


def merge(current, changes, path):
    if not changes:
        raise ValueError("Empty decision batch")
    for decision in changes:
        current[decision.id] = decision
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        json.dump([d.model_dump(exclude_defaults=True) for d in current.values()], out, indent=2)
        out.write("\n")
    Path(out.name).replace(path)


def scenario(row, decision):
    image, host = row["image"], row["host"]
    return dict(capture=row["capture"], name="process_" + row["id"],
                alert_title=f"Endpoint alert: {image} on {host}",
                alert=f"Alert on {host}: process {image}. Review this process and its related activity.",
                anchor_process_guid=row["anchor_process_guid"], description=decision.reason,
                expected_verdict=decision.verdict, expected_techniques=decision.techniques,
                accepted_techniques=decision.accepted)


def evidence(db, folder, row):
    settings = get_settings()
    capture = ingest_capture_dir(db, folder)
    events = build_slice(db, capture.id, row["anchor_process_guid"],
                         max_events=settings.max_slice_events, window_seconds=settings.slice_window_seconds)
    if not any(e["event_type"] == "process" and e["process_guid"] == row["anchor_process_guid"]
               and ntpath.basename(e["image"]) == row["image"]
               and (e["command_line"] or "") == row["command"] for e in events):
        raise ValueError(f"Missing reviewed anchor in slice for {row['capture']}")
    return capture.id, events


def slice_risk(events):
    for event in events:
        flags = findings(dict(image=event["image"] or "", command=event["command_line"] or "",
                              recording_techniques=[]))["flags"]
        if {"technique_id_in_telemetry", "possible_secret"}.intersection(flags):
            return True
    return False


def load(db, status, ledger=None):
    if status not in ("pilot", "approved"):
        raise ValueError("Select pilot or approved")
    cases = []
    ids = {}
    folders = {p.parent.name: p.parent for p in ROOT.glob("*/*/manifest.json")}
    decisions = reviewed(candidates(), ledger) if ledger else reviewed(candidates())
    for row, decision in decisions:
        if decision.status != status:
            continue
        name = row["capture"]
        ids[name], events = evidence(db, folders[name], row)
        if slice_risk(events):
            raise ValueError(f"Potential leakage in slice for {name}")
        cases.append(scenario(row, decision))
    if not cases:
        raise ValueError(f"No {status} cases")
    db.commit()
    return cases, ids


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["generate", "check", "inspect", "apply"])
    parser.add_argument("--status", choices=["pilot", "approved"], default="pilot")
    parser.add_argument("--id", help="candidate ID for inspect")
    parser.add_argument("--batch", type=Path, help="JSON array of explicit review decisions")
    args = parser.parse_args()
    if args.action == "apply":
        if not args.batch:
            parser.error("apply requires --batch")
        apply_batch(list(candidates()), args.batch)
        print(f"Updated {DECISIONS}")
        return
    if args.action == "inspect":
        from backend.database import SessionLocal
        row = next((r for r in candidates() if r["id"] == args.id), None)
        if not row:
            parser.error("Supply an existing candidate with --id")
        folder = next(p.parent for p in ROOT.glob("*/*/manifest.json") if p.parent.name == row["capture"])
        with SessionLocal() as db:
            _, events = evidence(db, folder, row)
            print(json.dumps({**row, **findings(row), "events": events}, indent=2))
        return
    if args.action == "generate":
        rows = list(candidates())
        if not rows:
            parser.error("No process anchors found. Stage the OTRF archives first.")
        decisions = {r["id"]: d for r, d in reviewed(rows, partial=True)}
        out = ROOT.parent / "review.jsonl"
        with out.open("w", encoding="utf-8") as stream:
            for row in rows:
                decision = decisions.get(row["id"])
                print(json.dumps({**row, **findings(row), "decision": decision.model_dump() if decision else None}), file=stream)
        print(f"{len(rows)} candidates, {len(decisions)} decisions, {out}")
    else:
        from backend.database import SessionLocal
        with SessionLocal() as db:
            cases, ids = load(db, args.status)
            print(f"{len(cases)} {args.status} cases verified across {len(ids)} captures")


if __name__ == "__main__":
    main()
