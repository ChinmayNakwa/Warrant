import hashlib
import io
import json
import zipfile

import httpx
import pytest

from scripts.bulk_otrf import PREFIX, NoTelemetry, discover, ingest, reviewed, stage


def archive(hosts):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("../events", "\n".join(json.dumps({
            "Hostname": host, "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1, "UtcTime": "2023-07-18 18:01:42.900", "Image": "test.exe",
        }) for host in hosts))
    data = buffer.getvalue()
    item = {"path": PREFIX + "test/host/sample.zip", "type": "blob", "size": len(data),
            "sha": hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()}
    return item, httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=data)))


def test_discovery(tmp_path):
    item, client = archive([])
    client.close()
    network = dict(item, path=PREFIX + "test/network/sample.zip", sha="other")
    tree = {"tree": [item, network, item]}
    assert list(discover(tree, set())) == [item]
    folder = tmp_path / "mixed"
    folder.mkdir()
    (folder / "labels.json").write_text(json.dumps({"scenarios": [{"source_file": item["path"]}]}))
    assert not list(discover(tree, reviewed(tmp_path)))
    with pytest.raises(ValueError):
        list(discover(dict(tree, truncated=True), set()))


def test_split_cache_and_reingest(tmp_path):
    item, client = archive(["a", "b", "a"])
    with client:
        folders, status = stage(client, item, tmp_path)
    assert status == "staged" and len(folders) == 2
    assert stage(client, item, tmp_path) == (folders, "cached")
    for folder, host in zip(folders, ["a", "b"]):
        assert json.loads((folder / "manifest.json").read_text())["host"] == host
        assert ingest(folder) == ingest(folder) == 1
    (folders[0] / "events.jsonl").write_text("")
    with pytest.raises(ValueError, match="mismatch"):
        stage(client, item, tmp_path)


def test_reject_invalid_archives(tmp_path):
    item, client = archive([])
    with client:
        with pytest.raises(ValueError, match="mismatch"):
            stage(client, dict(item, sha="0" * 40), tmp_path)
        with pytest.raises(NoTelemetry):
            stage(client, item, tmp_path)
    assert not list(tmp_path.iterdir())
