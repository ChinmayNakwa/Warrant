"""Run a single-pass Warrant cohort on a local MLX model, with no hosted API."""
import argparse
import fcntl
import hashlib
import json
import os
from importlib.metadata import version
from pathlib import Path


def identity(folder):
    files = sorted(p for p in folder.iterdir() if p.is_file() and
                   p.suffix in {".safetensors", ".json", ".txt", ".jinja"})
    if not any(p.suffix == ".safetensors" for p in files):
        raise ValueError("Expected local safetensors weights")
    hashes = {}
    for path in files + [Path(__file__)]:
        with path.open("rb") as handle:
            hashes[path.name] = hashlib.file_digest(handle, "sha256").hexdigest()
    return dict(files=hashes, versions={p: version(p) for p in ("mlx", "mlx-lm", "transformers")},
                decoding="greedy")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("cohort", choices=["default", "pilot", "controls"])
    parser.add_argument("--policy", choices=["classic", "adaptive"])
    parser.add_argument("--replay-classic", action="store_true",
                        help="Score adaptive repair from a complete classic run without generating new tokens")
    args = parser.parse_args()
    if args.replay_classic:
        if args.policy == "classic":
            parser.error("Replay targets the adaptive policy")
        args.policy = "adaptive"
    policy = args.policy or ("classic" if args.cohort == "default" else "adaptive")
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", WARRANT_REPAIR_POLICY=policy)
    info = identity(args.folder)
    fingerprint = hashlib.sha256(json.dumps(info, sort_keys=True).encode()).hexdigest()[:16]
    name = f"mlx-{fingerprint}-{args.cohort}-{policy}"
    source = Path("data/evaluation/checkpoints") / f"mlx-{fingerprint}-{args.cohort}-classic"
    if args.replay_classic:
        name += "-replay"
    root = (Path("data/evaluation/checkpoints") / name).resolve()
    root.mkdir(exist_ok=True, parents=True)
    os.environ["WARRANT_DATABASE_URL"] = f"sqlite:///{root / 'local.db'}"

    from alembic import command
    from alembic.config import Config
    from mlx_lm import load, stream_generate
    from mlx_lm.models.cache import make_prompt_cache, trim_prompt_cache

    from backend.config import get_settings
    from backend.guardrail.evaluation import run_evaluation, SuspendEvaluation
    from backend.guardrail.experiment import digest
    from backend.guardrail.live import Journal, save
    from backend.llm import TruncatedReply, response_metadata

    class LocalJournal(Journal):
        def bind(self, config):
            settings = config["settings"]
            for key in list(settings):
                if key.startswith("ollama_") or key in ("endpoint_digest", "llm_timeout_seconds"):
                    del settings[key]
            settings.update(llm_provider="mlx", local=info)
            config.pop("fingerprint")
            config["fingerprint"] = digest(config)
            if args.replay_classic:
                classic = json.loads((source / "experiment.json").read_text())
                classic.pop("fingerprint")
                classic["settings"]["repair_policy"] = "adaptive"
                if digest(classic) != config["fingerprint"]:
                    raise ValueError("Classic run must match except for repair policy")
            super().bind(config)

        def begin(self, scenario):
            super().begin(scenario)
            if args.replay_classic:
                if not (source / self.file.name).exists():
                    raise SuspendEvaluation("Classic scenario is incomplete")
                self.calls = json.loads((source / self.log.name).read_text())

        def finish(self, scenario, answers):
            if args.replay_classic:
                # Adaptive may skip trailing repairs. Journal checks each consumed
                # prompt hash and stage before returning its saved reply.
                if any(c["stage"] != "repair" for c in self.calls[self.pos:]):
                    raise SuspendEvaluation("Unexpected unused draft")
                self.calls = self.calls[:self.pos]
            return super().finish(scenario, answers)

    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        command.upgrade(Config("alembic.ini"), "head")
        if not args.replay_classic:
            model, tokenizer = load(args.folder.resolve(), tokenizer_config={"trust_remote_code": False})
            cache = make_prompt_cache(model)
        label = f"mlx/{args.folder.name}-{fingerprint}"
        budget = get_settings().max_reply_tokens

        previous = []

        def complete(system, prompt):
            nonlocal cache, previous
            if args.replay_classic:
                raise SuspendEvaluation("No matching classic request")
            try:
                tokens = tokenizer.apply_chat_template(
                    [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
                    tokenize=True, add_generation_prompt=True, return_dict=False,
                )
                # A repair starts with the same telemetry. Keep only the exact
                # shared token prefix, leaving at least one new token to sample.
                shared = 0
                for old, new in zip(previous, tokens[:-1]):
                    if old != new:
                        break
                    shared += 1
                discard = cache[0].size() - shared
                if discard < 0 or trim_prompt_cache(cache, discard) != discard:
                    cache = make_prompt_cache(model)
                    shared = 0
                previous = tokens
                chunks = []
                for step in stream_generate(model, tokenizer, tokens[shared:], max_tokens=budget,
                                            prompt_cache=cache):
                    chunks.append(step.text)
                response_metadata.get().update(model=label, input_tokens=len(tokens), cached_tokens=shared,
                                               output_tokens=step.generation_tokens)
            except Exception as exc:
                raise SuspendEvaluation("Local inference failed") from exc
            if step.finish_reason == "length":
                raise TruncatedReply()
            return "".join(chunks)

        journal = LocalJournal(root, partial=False)
        journal.request = complete
        ledger = Path("data/review/otrf_controls.json") if args.cohort == "controls" else None
        result = run_evaluation(
            journal, model=label, repeats=1, journal=journal, otrf_ledger=ledger,
            otrf_status=None if args.cohort == "default" else "pilot",
            on_progress=lambda n: print(f"{name} {n}/{journal.total}", flush=True),
        )
        result["cohort"] = args.cohort
        if args.replay_classic:
            result["replayed_from"] = source.name
        save(root.parent.parent / f"results_{name}.json", result)
        print(result["usage"]["outcomes"])


if __name__ == "__main__":
    main()
