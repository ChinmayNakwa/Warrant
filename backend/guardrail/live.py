"""Single-pass, resumable free Nemotron benchmark. Run from the repository root."""
import ast
import json
import os
import sys
import time
from pathlib import Path

from backend.config import get_settings

MODEL = "openrouter/nvidia/nemotron-3.5-super-vl:free"


def save(path, value):
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(value), encoding="utf-8")
    tmp.replace(path)


def quota(root):
    path = root / "pause"
    if not path.exists():
        return None, None
    code, reset, limit = ast.literal_eval(path.read_text())
    if code != 429 or not reset:
        return None, limit
    stamp = int(reset)
    return stamp // 1000 if stamp > 10**11 else stamp, limit


def locked(root):
    import fcntl
    with (root / "lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def status(root):
    if not root.exists():
        return {"state": "inactive"}
    reset, limit = quota(root)
    cases = list(root.glob("case*.json"))
    logs = [json.loads(p.read_text()) for p in root.glob("calls*.json")]
    seconds = sum(c["seconds"] for log in logs for c in log)
    total = int((root / "total").read_text()) if (root / "total").exists() else 56
    running = locked(root)
    state = "running" if running else "ready"
    if (root / "pause").exists():
        state = "quota" if reset and reset > time.time() else ("ready" if reset else "blocked")
    if (root / "manual").exists():
        state = "pausing" if running else "paused"
    if (root / "complete").exists():
        state = "complete"
    policy = root / "policy"
    return dict(state=state, total=total, completed=len(cases), partial=len(logs)-len(cases),
                remaining_minutes=round(seconds / len(cases) * (total - len(cases)) / 60) if cases else None,
                responses=sum(map(len, logs)), reset=reset, limit=limit, model=MODEL,
                policy=policy.read_text().strip() if policy.exists() else "classic",
                active=running, repairs=sum(c["stage"] == "repair" for log in logs for c in log))


class Journal:
    """Record calls by repeat, case and position, including intermediate repairs."""

    def __init__(self, root, *, partial=True, control=None):
        self.root = root
        self.partial = partial
        self.control = control
        self.repeat = 0
        self.records = []

    def bind(self, config):
        path = self.root / "experiment.json"
        if path.exists():
            if json.loads(path.read_text()) != config:
                raise ValueError("Experiment changed. Start a new checkpoint.")
        elif any(self.root.glob("calls*.json")):
            raise ValueError("Legacy checkpoint has no experiment identity. Use a fresh directory.")
        else:
            save(path, config)
        self.repeats = config["repeats"]

    def order(self, scenarios):
        self.total = len(scenarios)
        save(self.root / "total", self.total * getattr(self, "repeats", 1))
        self.index = {(s["capture"], s["name"]): i for i, s in enumerate(scenarios)}
        if len(self.index) != self.total:
            raise ValueError("Duplicate scenario key")
        manifest = self.root / "manifest.json"
        keys = [list(key) for key in self.index]
        if manifest.exists() and json.loads(manifest.read_text()) != keys:
            raise ValueError("Benchmark scenarios changed since checkpoint")
        save(manifest, keys)
        return scenarios

    def case(self, scenario):
        index = self.repeat * self.total + self.index[scenario["capture"], scenario["name"]]
        return self.root / f"case{index}.json"

    def begin(self, scenario):
        self.file = self.case(scenario)
        self.log = self.file.with_name(self.file.name.replace("case", "calls"))
        self.calls = json.loads(self.log.read_text()) if self.log.exists() else []
        self.pos = 0

    def finish(self, scenario, answers):
        if self.pos != len(self.calls):
            raise RuntimeError("Unused checkpoint responses")
        if self.file.exists():
            previous = json.loads(self.file.read_text())
            if previous["name"] != scenario["name"] or previous["answers"] != answers:
                raise RuntimeError("Cached answer replay changed")
        else:
            save(self.file, dict(name=scenario["name"], answers=answers))
        return sum(c["seconds"] for c in self.calls if c["stage"] != "review")

    def observe(self, response):
        from backend.guardrail.evaluation import SuspendEvaluation
        if response.status_code in (401, 402, 403, 404, 429):
            headers = response.headers
            reset = None
            if response.status_code == 429:
                reset = retry_time(headers)
            save(self.root / "pause", [response.status_code, str(reset or ""),
                                      str(headers.get("x-ratelimit-limit", ""))])
            raise SuspendEvaluation()

    def __call__(self, system, prompt):
        from backend.guardrail.evaluation import SuspendEvaluation
        from backend.guardrail.experiment import measure, request_key, reply
        stage = "review" if "\n<<<DRAFT " in prompt else "repair" if "\n<<<PREVIOUS_ANSWER id=" in prompt else "draft"
        key = request_key(system, prompt)
        if self.pos == len(self.calls):
            if self.file.exists():
                raise SuspendEvaluation("Missing cached response")
            for attempt in range(3):
                if self.control:
                    self.control()
                if (self.root / "manual").exists() or (self.root / "pause").exists():
                    raise SuspendEvaluation()
                item = measure(self.request, system, prompt)
                message = item.get("error", "")
                if not any(s in message for s in ("could not reach", "timed out", "HTTP 5")):
                    break
                if attempt == 2:
                    raise SuspendEvaluation("Provider unavailable after three attempts")
                time.sleep(2 ** attempt)
            self.calls.append(dict(**item, stage=stage, key=key, retries=attempt))
            try:
                save(self.log, self.calls)
            except OSError as exc:
                raise SuspendEvaluation("Could not write checkpoint") from exc
        cached = self.calls[self.pos]
        if cached["stage"] != stage or cached.get("key") != key:
            raise SuspendEvaluation("Checkpoint prompt mismatch")
        self.pos += 1
        self.records.append({k: v for k, v in cached.items() if k not in ("text", "error")})
        return reply(cached)


def retry_time(headers):
    from email.utils import parsedate_to_datetime
    now = int(time.time())
    reset = headers.get("x-ratelimit-reset", "")
    if reset.isdigit() and len(reset) <= 13:
        stamp = int(reset)
        if stamp > 10**11:
            stamp //= 1000
        if stamp > now:
            return stamp
    delay = headers.get("retry-after", "")
    if delay.isdigit() and len(delay) <= 8:
        return now + max(1, int(delay))
    try:
        return max(now + 1, int(parsedate_to_datetime(delay).timestamp()))
    except (TypeError, ValueError, OverflowError):
        return now + 120


def main():
    import fcntl
    import logging
    root = Path(get_settings().evaluation_dir).resolve() / "live"
    root.mkdir(parents=True, exist_ok=True)
    lock = (root / "lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if (root / "manual").exists() or (root / "complete").exists():
        return
    action = sys.argv[1]
    if action not in ("resume", "report"):
        raise ValueError("Use resume or report")
    if action == "resume" and (root / "pause").exists():
        reset, _ = quota(root)
        if not reset or reset > time.time():
            print("Waiting for reset", reset)
            return
        (root / "pause").unlink()
    policy = root / "policy"
    if not policy.exists():
        policy.write_text(get_settings().repair_policy)
    os.environ["WARRANT_REPAIR_POLICY"] = policy.read_text().strip()
    os.environ["WARRANT_DATABASE_URL"] = "sqlite:///" + str(root / "base.db")
    get_settings.cache_clear()
    from alembic import command
    from alembic.config import Config
    from backend.guardrail import evaluation as e
    from backend.llm import select_completer
    command.upgrade(Config("alembic.ini"), "head")
    logging.getLogger("warrant.experiment").disabled = False
    logging.getLogger("warrant.experiment").setLevel(logging.INFO)
    journal = Journal(root)
    journal.request, model = select_completer(get_settings(), observe=journal.observe)
    if model != MODEL:
        raise ValueError("Live evaluation requires the free Nemotron model")
    if action == "report":
        def offline(*args):
            raise e.SuspendEvaluation()
        journal.request = offline
    try:
        doc = e.run_evaluation(journal, model=model, repeats=1, include_self_review=True, journal=journal)
    except e.SuspendEvaluation:
        print("Suspended before first completed case")
        return
    doc["live_responses"] = status(root)["responses"]
    save(root.parent / "results_live.json", doc)
    if doc["complete"]:
        (root / "complete").touch()
    print(len(doc["scenarios"]), "cases saved")


if __name__ == "__main__":
    main()
