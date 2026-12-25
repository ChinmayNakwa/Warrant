"""Discover Windows host recordings and optionally stage or ingest them."""
import argparse
import hashlib
import json
import re
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import httpx

from scripts.fetch_otrf_capture import CAPTURES_ROOT, COMMIT, REPOSITORY, NoTelemetry, adapt_zip, write_capture, dataset_url

TREE = f"https://api.github.com/repos/{REPOSITORY}/git/trees/{COMMIT}?recursive=1"
ROOT = CAPTURES_ROOT.parent / "otrf" / "hosts"
PREFIX = "datasets/atomic/windows/"


def reviewed(root):
    paths = set()
    for path in root.glob("*/labels.json"):
        labels = json.loads(path.read_text(encoding="utf-8"))
        paths.add(labels.get("provenance", {}).get("source_file"))
        paths.update(s.get("source_file") for s in labels["scenarios"])
    return paths


def discover(tree, excluded):
    if tree.get("truncated"):
        raise ValueError("Incomplete GitHub tree")
    seen = {i["sha"] for i in tree["tree"] if i["path"] in excluded}
    for item in sorted(tree["tree"], key=lambda i: i["path"]):
        path = item["path"]
        if item["type"] != "blob" or not re.fullmatch(PREFIX + r"[\w-]+/host/[\w.-]+\.zip", path):
            continue
        if path in excluded or item["sha"] in seen:
            continue
        seen.add(item["sha"])
        yield item


def download(client, item, *, url=None):
    if not 0 < item["size"] <= 50_000_000:
        raise ValueError("Invalid archive size")
    dataset = item["path"][len(PREFIX):-4]
    data = bytearray()
    with client.stream("GET", url or dataset_url(dataset)) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes(65536):
            data.extend(chunk)
            if len(data) > item["size"]:
                raise ValueError("Oversize download")
    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if digest != item["sha"] or len(data) != item["size"]:
        raise ValueError("Git blob mismatch")
    return bytes(data)


def stage(client, item, root):
    dataset = item["path"][len(PREFIX):-4]
    name = "otrf_" + dataset.split("/")[-1][:48].lower() + "_" + item["sha"][:10]
    dest = root / name
    if dest.exists():
        folders = sorted(p for p in dest.iterdir() if p.is_dir())
        if not folders:
            raise ValueError("Incomplete capture")
        for folder in folders:
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            if (manifest["source"]["host_count"] != len(folders)
                    or manifest["source"].get("blob") != item["sha"] or manifest["name"] != folder.name
                    or manifest["events_sha256"] != hashlib.sha256((folder / "events.jsonl").read_bytes()).hexdigest()):
                raise ValueError("Existing capture mismatch")
        return folders, "cached"
    data = download(client, item)
    lines, hosts, counts = adapt_zip(data, source="OTRF Security-Datasets (MIT)", include_host=True)
    if not lines:
        raise NoTelemetry(dataset)
    grouped = defaultdict(list)
    for line in lines:
        grouped[json.loads(line)["System"]["Computer"]].append(line)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        batch = Path(tmp) / name
        for index, host in enumerate(sorted(hosts), 1):
            key = f"{name}_{index}"
            folder = batch / key
            manifest = write_capture(batch, dataset, key, data, grouped[host], Counter({host: hosts[host]}), counts)
            manifest["source"]["host_count"] = len(hosts)
            manifest["source"]["blob"] = item["sha"]
            manifest["source"]["host_records_kept"] = hosts[host]
            manifest["events_sha256"] = hashlib.sha256((folder / "events.jsonl").read_bytes()).hexdigest()
            manifest["notes"] = "Unreviewed OTRF host. Source counts cover the entire archive."
            (folder / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        batch.rename(dest)
    return sorted(dest.iterdir()), "staged"


def ingest(folder):
    from backend.database import SessionLocal
    from backend.telemetry.ingest import ingest_capture_dir

    with SessionLocal.begin() as db:
        capture = ingest_capture_dir(db, folder)
        if not capture.event_count:
            raise ValueError("No ingestible events")
        return capture.event_count


def index_captures(root):
    """List process anchors for manual incident entry without guessing verdicts."""
    rows = []
    for path in sorted(root.glob("*/*/manifest.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        anchors = []
        with (path.parent / "events.jsonl").open(encoding="utf-8") as events:
            for line in events:
                event = json.loads(line)
                data = event["EventData"]
                if event["System"]["EventID"] == 1 and data.get("ProcessGuid"):
                    anchors.append({k: data.get(k) for k in ("Image", "ProcessGuid", "UtcTime")})
        rows.append({"capture": manifest["name"], "host": manifest["host"],
                     "events": manifest["event_count"], "source": manifest["source"]["path"],
                     "processes": anchors})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list", "stage", "ingest", "index"])
    parser.add_argument("--limit", type=int)
    parser.add_argument("--match", default="", help="substring of source path")
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    if args.action == "index":
        if args.match or args.limit:
            parser.error("index covers all staged archives")
        print(json.dumps(index_captures(ROOT), indent=2))
        return
    failed = 0
    with httpx.Client(timeout=120, transport=httpx.HTTPTransport(retries=2)) as client:
        tree = client.get(TREE).raise_for_status().json()
        items = [i for i in discover(tree, reviewed(CAPTURES_ROOT)) if args.match in i["path"]][:args.limit]
        print(f"{len(items)} candidates")
        for item in items:
            if args.action == "list":
                print(item["size"], item["path"])
                continue
            ROOT.mkdir(parents=True, exist_ok=True)
            try:
                folders, status = stage(client, item, ROOT)
                status += f" {len(folders)} hosts"
                if args.action == "ingest":
                    status += f" {sum(ingest(f) for f in folders)} events ingested"
                print(status, item["path"], flush=True)
            except NoTelemetry:
                print("unsupported", item["path"])
            except Exception as exc:
                failed += 1
                print("failed", item["path"], exc, flush=True)
    if failed:
        raise SystemExit(f"{failed} failed")


if __name__ == "__main__":
    main()
