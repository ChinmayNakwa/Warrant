"""Refresh the small, offline OTRF mapping index from verified upstream YAML."""
import json
import re
from pathlib import Path

import httpx
import yaml

from scripts.bulk_otrf import COMMIT, PREFIX, REPOSITORY, TREE, download

INDEX = Path(__file__).resolve().parents[1] / "data/review/otrf_metadata.json"


def extract(records):
    sources = {}
    for record in records:
        ids = set()
        for mapping in record.get("attack_mappings") or []:
            technique = mapping["technique"]
            sub = mapping.get("sub-technique")
            if sub is not None and str(sub).isdigit():
                technique += "." + str(sub).zfill(3)
            if re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique):
                ids.add(technique)
        for file in record.get("files") or []:
            path = file["link"].partition("/" + PREFIX)[2]
            if "/host/" in path and path.endswith(".zip"):
                sources.setdefault(PREFIX + path, []).append({
                    "id": record["id"], "techniques": sorted(ids),
                })
    return {"commit": COMMIT, "sources": sources}


def main():
    with httpx.Client(timeout=60) as client:
        tree = client.get(TREE).raise_for_status().json()
        if tree.get("truncated"):
            raise ValueError("Incomplete GitHub tree")
        records = []
        for item in tree["tree"]:
            if re.fullmatch(r"datasets/atomic/_metadata/SDWIN[\w-]+\.yaml", item["path"]):
                url = f"https://raw.githubusercontent.com/{REPOSITORY}/{COMMIT}/{item['path']}"
                records.append(yaml.safe_load(download(client, item, url=url)))
    INDEX.write_text(json.dumps(extract(records), indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
