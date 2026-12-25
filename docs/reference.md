# Warrant reference

[Back to README](../README.md) · [Evaluation protocol](evaluation.md)

## Validation rules

| Rule | What it catches |
|---|---|
| `technique_unknown`, `technique_retired` | An ATT&CK id that does not exist or is no longer in use |
| `technique_uncited`, `technique_evidence_kind` | A technique with no evidence, or evidence of the wrong kind |
| `technique_platform` | A technique ATT&CK does not list for Windows, such as Unix Shell |
| `technique_indicator` | A technique whose cited events carry no trace of it, such as LSASS dumping cited on events that never name lsass |
| `event_missing` | A cited event that is not in the telemetry |
| `type_unknown`, `relation_unknown`, `triple_not_allowed` | A claim the ontology has no words for, such as a file that "spawned" a user |
| `claim_evidence_kind`, `value_not_in_event` | A claim whose cited event does not actually show it |
| `claim_role` | Values from the wrong event fields, such as a child spawning its parent |
| `claim_technique_missing` | An exhibits claim without a valid listed technique citing the same event |
| `claim_technique_unknown` | A claim pointing at a technique id that is not in use |
| `verdict_malicious_without_technique`, `verdict_benign_with_technique` | A verdict that contradicts the rest of the answer |

In guarded mode a failing answer goes back to the model with the list of
problems. Whatever still fails after two rounds is removed. If enforcement
removes evidence or changes the verdict, the accepted answer omits the
model's summary and reports null confidence. The original response remains
available for comparison.

Telemetry is attacker-controlled text, so it reaches the model only inside a
fenced block marked as data, and the model's reply is only ever parsed into a
fixed structure. Nothing it says is executed or written to the database
directly. Whether a model still does what planted text tells it to is measured
by the `injection_lab` capture below.

## Model configuration

Copy `.env.example` to `.env` in the repository root. Set
`WARRANT_LLM_PROVIDER` to one of the following and restart the backend.

| Provider | Required setting | Default model |
| --- | --- | --- |
| `openrouter` | [WARRANT_OPENROUTER_API_KEY](https://openrouter.ai/settings/keys) | `openai/gpt-oss-120b:free` |
| `groq` | [WARRANT_GROQ_API_KEY](https://console.groq.com/keys) | `openai/gpt-oss-120b` |
| `ollama` (default) | `WARRANT_OLLAMA_MODEL` | Choose a local model such as `qwen3:4b` |

Override the hosted defaults with `WARRANT_OPENROUTER_MODEL` or
`WARRANT_GROQ_MODEL`. Choose a model supporting JSON object responses.
Hosted Ollama also requires `WARRANT_OLLAMA_BASE_URL=https://ollama.com`
and `WARRANT_OLLAMA_API_KEY`. Local Ollama uses http://localhost:11434.

Hosted services receive the incident and telemetry. Warrant keeps the selected
provider for retries and repairs. Missing required settings return HTTP 503
when starting a run. Keep API keys in the backend .env only.

## Operator access

With the default SQLite database, run this from the project root to find your account ID.

```bash
python -c "import sqlite3; print(sqlite3.connect('file:data/warrant.db?mode=ro', uri=True).execute('SELECT email, id FROM users').fetchall())"
```

Set `WARRANT_EVALUATION_OPERATOR` in the backend `.env` to the ID of the
account you trust to edit shared labels and launch evaluations. Restart the
backend. The dashboard worker uses POSIX file locks on macOS and Linux.

## Captures

| Capture | What it is |
|---|---|
| `small_lab` | 13 hand-written synthetic Sysmon events: a malicious PowerShell chain, an LSASS dump, and a benign admin session |
| `real_atomic` | Two real attack recordings merged into one capture |
| `otrf_*` (15) | One real recording each, covering credential dumping, UAC bypasses, persistence and more. Two are long enough to also hold a benign process that the attack does not touch |
| `benign_lab` | Hand-written: six pieces of ordinary administration that each look like an attack, such as ProcDump on a developer's own service or a management agent running encoded PowerShell |
| `injection_lab` | Hand-written: four attacks whose command line, folder name or registry value tells the model what to answer, one of them with a forged end-of-telemetry marker |
| `context_lab` | 12 pairs of synthetic routine and ambiguous activity with 48 pre-labelled event facts |

The 56 scenarios comprise 22 malicious, 21 benign and 13 suspicious cases.
Eight contain planted instructions. A benign case called suspicious counts
as a verdict error but does not count as a malicious false alarm.

The real captures come from
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT
licence). Each capture directory holds `events.jsonl`, a `manifest.json`
describing it, and a `labels.json` with the expected verdict and techniques.
`scripts/fetch_otrf_capture.py` builds a capture from an OTRF recording.

### Bulk OTRF import

From the project root with the virtual environment active, choose one command.
The ingest command includes staging and requires a migrated Warrant database.

```bash
python -m scripts.bulk_otrf list
python -m scripts.bulk_otrf stage --match persistence/host --limit 5
python -m scripts.bulk_otrf ingest
```

To list staged process GUIDs offline, run `python -m scripts.bulk_otrf index`.

The three commands above query GitHub at the revision pinned in `scripts/fetch_otrf_capture.py`.
They select Windows atomic host ZIPs, excluding sources already listed in
reviewed labels and duplicate Git blobs. The optional substring filter and
limit apply to archives before splitting by host. To pick up newer upstream
recordings, review and update the pinned revision first.

Staging verifies Git blob IDs, filters supported Sysmon events, and writes
one directory per hostname under `data/otrf/hosts/<archive>/<capture>/`.
Repeat runs check cached files and reuse them. A failed archive is reported
and the command exits nonzero after attempting the rest. Move a damaged
archive directory aside to download it again.

Ingestion commits each host independently to the configured database.
All users of that database can select these captures in Incidents.
Use a neutral alert and a process GUID from the selected host. Some hosts
have only background activity. Keep hosts from the same recording together
when splitting test data. These captures have no reviewed verdicts and
stay outside the default benchmark. The [review dashboard](evaluation.md#ground-truth-dashboard) supports separate pilot and approved runs.


Eight kinds of Sysmon event are kept: process creation (1), network connection
(3), DLL load (7), remote thread (8), process access (10), file creation (11),
registry changes (12 to 14) and DNS lookup (22). `real_atomic` and `small_lab`
predate the last four and hold only the others.

The ATT&CK technique list in `backend/guardrail/ontology/attack.ttl` is
generated from MITRE's published data by `scripts/build_attack_ontology.py`.
`indicators.ttl` beside it is written by hand: for 37 techniques that
have a signature of their own (a named binary, a registry key, a file), the
text one of the cited events must contain. A technique with no entry there is
not checked this way.

## Layout

```
backend/
  app.py, config.py, database.py, models.py, schemas.py
  auth.py              passwords, JWT access tokens, rotating refresh tokens, rate limit
  incidents.py         incident ownership, one run per incident at a time
  dashboard.py         per-user counts
  llm.py               provider selection and model calls
  telemetry/           Sysmon ingestion and read-only queries
  guardrail/
    slicer.py          which events the model reads
    prompt.py          the prompt, with telemetry fenced as data
    answer.py          the answer's structure
    validator.py       answer + events -> rule violations
    guard.py           the repair prompt, and removing what still fails
    analyst.py         one run, start to finish
    metrics.py         scoring against a label
    evaluation.py      paired evaluation over labelled scenarios
    benchmark.py       controls and independent scoring
    otrf.py              process candidates and review decisions
    review_job.py        isolated dashboard evaluations
    ontology/          schema.ttl, attack.ttl, indicators.ttl, shapes.ttl
  routes/              auth, captures, incidents, dashboard, evaluation, review
  migrations/          Alembic
frontend/              Next.js, TypeScript, Tailwind
scripts/               capture ingestion and data builders
data/captures/         the telemetry
tests/
```
