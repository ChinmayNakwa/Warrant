"""Verify that each Phase 2.2 holdout anchor comes from a distinct, unused recording."""
import json


def ensure_disjoint(reference, holdout):
    paths, archives = set(), set()
    for group, sources in (("reference", reference), ("holdout", holdout)):
        for source in sources:
            path, digest = source.get("path"), source.get("zip_sha256")
            if not path or not digest:
                raise ValueError("Missing recording identity")
            if group == "holdout" and (path in paths or digest in archives):
                raise ValueError("Holdout recording overlaps another case")
            paths.add(path)
            archives.add(digest)


def process_ids(folder):
    with (folder / "events.jsonl").open() as events:
        for line in events:
            guid = json.loads(line)["EventData"].get("ProcessGuid")
            if guid:
                yield guid.casefold()


def check():
    from backend.guardrail.otrf import DATA, ROOT, REVIEW, candidates, reviewed

    rows = list(candidates())
    folders = {p.parent.name: p.parent for p in ROOT.glob("*/*/manifest.json")}
    sources = {name: json.loads((folder / "manifest.json").read_text())["source"]
               for name, folder in folders.items()}
    prior = [sources[row["capture"]] for ledger in ("decisions", "controls", "holdout")
             for row, _ in reviewed(rows, REVIEW / f"otrf_{ledger}.json")]
    legacy = set()
    for path in (DATA / "captures").glob("*/manifest.json"):
        manifest = json.loads(path.read_text())
        if manifest["name"] == "real_atomic":
            # Two older recordings merged before archive hashes were recorded.
            legacy.update(process_ids(path.parent))
        elif not manifest.get("synthetic"):
            prior.append(manifest["source"])
    ledger = REVIEW / "otrf_unseen.json"
    selected = reviewed(rows, ledger)
    if not selected or any(d.status != "pilot" for _, d in selected):
        raise ValueError("Expected provisional holdout labels")
    ensure_disjoint(prior, [sources[row["capture"]] for row, _ in selected])
    for row, _ in selected:
        if not legacy.isdisjoint(process_ids(folders[row["capture"]])):
            raise ValueError("Holdout shares process IDs with legacy data")
    return ledger, len(selected)


if __name__ == "__main__":
    print(f"{check()[1]} distinct holdout recordings verified")
