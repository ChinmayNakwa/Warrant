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
    def __init__(self, root):
        self.root = root

    def order(self, scenarios):
        self.total = len(scenarios)
        save(self.root / "total", self.total)
        self.index = {(s["capture"], s["name"]): i for i, s in enumerate(scenarios)}
        manifest = self.root / "manifest.json"
        keys = [list(key) for key in self.index]
        if manifest.exists() and json.loads(manifest.read_text()) != keys:
            raise ValueError("Benchmark scenarios changed since checkpoint")
        save(manifest, keys)
        def priority(scenario):
            path = self.case(scenario)
            if path.exists():
                return 0
            return 1 if path.with_name(path.name.replace("case", "calls")).exists() else 2
        return sorted(scenarios, key=priority)

    def case(self, scenario):
        return self.root / f"case{self.index[scenario['capture'], scenario['name']]}.json"

    def begin(self, scenario):
        self.file = self.case(scenario)
        self.log = self.file.with_name(self.file.name.replace("case", "calls"))
        self.calls = json.loads(self.log.read_text()) if self.log.exists() else []
        self.pos = 0

    def finish(self, scenario, answers):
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
            reset = headers.get("x-ratelimit-reset")
            if response.status_code == 429 and not reset:
                reset = int(time.time()) + int(headers.get("retry-after", "120"))
            save(self.root / "pause", [response.status_code, str(reset or ""),
                                      str(headers.get("x-ratelimit-limit", ""))])
            raise SuspendEvaluation()

    def __call__(self, system, prompt):
        from backend.guardrail.evaluation import SuspendEvaluation
        from backend.llm import ModelError
        stage = "review" if "<<<DRAFT " in prompt else "repair" if "<<<PREVIOUS_ANSWER id=" in prompt else "draft"
        if self.pos == len(self.calls):
            if self.file.exists():
                raise RuntimeError("Missing cached model response")
            if (self.root / "manual").exists() or (self.root / "pause").exists():
                raise SuspendEvaluation()
            start = time.monotonic()
            try:
                item = dict(text=self.request(system, prompt))
            except ModelError as exc:
                if "could not reach" in str(exc) or "timed out" in str(exc) or "HTTP 5" in str(exc):
                    raise SuspendEvaluation() from exc
                item = dict(error=str(exc))
            self.calls.append(dict(**item, stage=stage, seconds=time.monotonic()-start))
            save(self.log, self.calls)
        cached = self.calls[self.pos]
        self.pos += 1
        if cached["stage"] != stage:
            raise RuntimeError("Checkpoint stage mismatch")
        if "error" in cached:
            raise ModelError(cached["error"])
        return cached["text"]


def main():
    import fcntl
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
