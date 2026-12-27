# Reproducible evaluations

## Frozen reference

These historical results precede deterministic event ordering. Each cohort ran once
on `openrouter/nvidia/nemotron-3.5-super-vl:free`. Keep the cohorts separate.
The pilot labels are provisional and contain no benign controls.

| Cases | Policy | Verdict matches, first → guarded | Unmatched observations, first → guarded |
| --- | --- | --- | --- |
| 56 default | Classic | 45 → 46 | 20 → 1 |
| 17 OTRF pilot | Adaptive | 7 → 7 | 6 → 0 |

Local report SHA-256 digests, in table order

```
1ce79ec888c9312f4d7e42d9e7781ae67c28e490633d0bbb6a0f4d9ff8d5f320
94adc8bf6a3ef8c7346e75c1ac7b80525a9e96e68c254b775a3098f34ff6eee7
```

The reports and provider replies stay private. These numbers are a reference for
future comparisons. The original reports lack the new experiment manifests, so
their exact prompts cannot be reconstructed from these hashes.

## Reproduce a run

1. Use a dedicated database. The CLI resets the evaluation user.
2. Configure a local model or a free OpenRouter endpoint. Check that the selected
   OpenRouter ID ends in `:free`. The provider receives the selected telemetry.
3. Use a unique checkpoint name on macOS or Linux. Run from the repository root
   in the active virtual environment.

```bash
export WARRANT_DATABASE_URL=sqlite:///./data/benchmark.db
python -m alembic upgrade head
python -m backend.guardrail.evaluation --captures small_lab --repeats 1 --checkpoint sample-01
```

Run the same command after interruption. To intentionally request new model
outputs, choose a new name. Avoid concurrent CLI runs on the same database.

- **CLI** stores private checkpoints under `data/evaluation/checkpoints/<name>/`.
  Interrupt with Ctrl+C and repeat the command to resume.
- **Ground truth** uses a separate SQLite database and one checkpoint per job
  under `data/evaluation/review/`. Pause, resume, retry a failed worker or
  stop the current run. A stop ends that run. Controls take effect at the
  next boundary between model requests or cases.
- **Recovery** replays saved responses to recompute validation and metrics.
  Repeats have separate slots. A process killed before a reply is written
  may need to repeat that in-flight request.
- **Retries** allow three attempts for connection failures, timeouts and
  server errors. A rate limit pauses the job until the reset time. Resume
  manually after that time. Fix provider access before retrying authorization
  failures. A truncated draft gets one shorter retry. A truncated repair can retry
  only within the existing repair budget. Malformed replies are counted separately.
- **Privacy** keep checkpoints private. They contain model replies and may
  include parts of the source logs. Reports omit API keys and raw prompts.

## What remains constant

Warrant reserves a slot for the alerted process. Ties are broken with a key
derived from the capture name and the raw event, including before database row
limits apply. Database row IDs and random prompt fences can vary. Event
selection, order and citation references remain stable for the same data.

Each report records the selected model, application settings, labels, datasets,
prompt code, ontology and pipeline versions through a configuration manifest
and content hashes. A checkpoint refuses configuration or prompt drift.
Provider defaults and model weights can change independently. A fresh run may
give different answers even with the same fingerprint.

Open **Evaluation** and expand the experiment details for token counts,
response outcomes and inference time. Missing provider counts remain unknown.
Cached calls retain the original latency. Raw model text is excluded from the
structured call logs.
