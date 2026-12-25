![Warrant — Check AI claims against Sysmon events](docs/header.svg)

Warrant checks an AI incident report against Windows Sysmon events. It shows which claims have evidence, which ones the model corrected, and which ones Warrant removed.

## How it works

For example, if Sysmon shows that PowerShell started a process, a report that reverses the parent and child fails validation. Both process names appear in the log, but their roles matter.

```mermaid
flowchart LR
    A[Up to 120 Sysmon events] --> C[Model draft]
    C --> D[Baseline]
    C --> E["Check claims and ATT&CK IDs"]
    E -->|Up to two repairs| F[Model revision]
    F --> E
    E -->|Remove unsupported claims| H[Guarded report]
```

**Baseline** keeps the first answer. **Guarded** removes unsupported claims and techniques after repair and adjusts the verdict if needed. Both start from the same draft during evaluation.

[Evidence graph](docs/screenshots/landing-graph.png) · [Landing page](docs/screenshots/landing.png) · [Guarded incident](docs/screenshots/run-page.png) · [Explore the validation rules](docs/reference.md#validation-rules)

## Quick start

Use Python 3.12 and Node.js 20.9 or later. Run these commands from the repository root.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt
cp -n .env.example .env
```

On Windows, use `py -3.12 -m venv .venv`, activate with `.venv\Scripts\Activate.ps1`, and copy `.env.example` to `.env` if needed.

Choose a model in `.env`. For local Ollama, install the model first with `ollama pull qwen3:4b`.

```dotenv
WARRANT_LLM_PROVIDER=ollama
WARRANT_OLLAMA_MODEL=qwen3:4b
```

[OpenRouter and Groq](docs/reference.md#model-configuration) are also supported. Hosted providers receive the incident and selected telemetry.

**Start the backend** with the sample capture.

```bash
python -m alembic upgrade head
python -m scripts.ingest_capture data/captures/small_lab
python -m uvicorn backend.app:app --reload
```

**Start the frontend** in a second terminal.

```bash
cd frontend
npm ci
npm run dev
```

Open [localhost:3000](http://localhost:3000), sign up, and go to **Incidents**. Create an incident using `small_lab`, then run **Guarded** to inspect the evidence.

## Ground truth review

Import Windows recordings from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) with the virtual environment active.

```bash
python -m scripts.bulk_otrf ingest
```

```mermaid
flowchart LR
    A[OTRF recordings] --> B[Split by host]
    B --> C[Process candidates]
    C --> D{Review evidence}
    D -->|Provisional| E[Pilot run]
    D -->|Approved| F[Approved run]
    D -->|Rejected| G[Exclude from scoring]
```

On macOS or Linux, [enable operator access](docs/reference.md#operator-access) and restart the backend. Open **Ground truth** to inspect events, record a verdict, and choose which cases to evaluate.

![Dark-mode review queue with a selected process, ATT&CK mapping and decision form](docs/screenshots/review-queue-dark.png)

[Evidence inspector](docs/screenshots/review-evidence-dark.png) · [Run setup](docs/screenshots/review-launch-dark.png) · [Review guide](docs/evaluation.md#ground-truth-dashboard)

## Evaluation

The default benchmark has **56 scenarios** across 22 malicious, 21 benign, and 13 suspicious cases. Pilot and approved OTRF runs are scored separately.

Select **Run evaluation** in **Ground truth**, choose a group and repeat count, then open **Evaluation** to compare verdict accuracy, technique precision and recall, and evidence support. Hosted runs may incur charges.

[Benchmark and CLI guide](docs/evaluation.md) · [Datasets and imports](docs/reference.md#captures) · [Project layout](docs/reference.md#layout)

## Tests

```bash
python -m pytest -q
cd frontend && npm test
```

[MIT License](LICENSE)
