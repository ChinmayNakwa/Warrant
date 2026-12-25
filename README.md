![Warrant — Check AI claims against Sysmon events](docs/header.svg)

Warrant checks an AI incident report against Windows Sysmon events. It shows which claims have evidence, which ones the model corrected, and which ones Warrant removed.

## How it works

For example, if Sysmon shows that PowerShell started a process, a report that reverses the parent and child fails validation. Both process names appear in the log, but their roles matter.

```mermaid
flowchart TD
    A[Up to 120 Sysmon events] --> B[Model draft]
    B --> C[Baseline report]
    B --> D["Check claims and ATT&CK techniques"]
    D -->|Request repair| E[Model revision]
    E -->|Up to twice| D
    D --> F[Remove unsupported claims]
    F --> G[Guarded report]
```

**Baseline** keeps the first answer. **Guarded** removes unsupported claims and techniques after repair and adjusts the verdict if needed. Both start from the same draft during evaluation.

[Evidence graph](docs/screenshots/landing-graph.png) · [Landing page](docs/screenshots/landing.png) · [Guarded incident](docs/screenshots/run-page.png) · [Explore the validation rules](docs/reference.md#validation-rules)

## Quick start

Install **Python 3.12** and **Node.js 20.9+** with npm. Run the commands below from the repository root.

| Step | macOS / Linux | Windows |
| --- | --- | --- |
| Set up once | `python3.12 scripts/setup.py` | `py -3.12 scripts/setup.py` |
| Start the API in terminal 1 | `python3.12 scripts/dev.py backend` | `py -3.12 scripts/dev.py backend` |
| Start the UI in terminal 2 | `python3.12 scripts/dev.py frontend` | `py -3.12 scripts/dev.py frontend` |

[Setup](scripts/setup.py) installs dependencies, creates `.env` if missing, migrates the configured database, and loads the 13-event `small_lab` capture.

- **Local model** — Install [Ollama](https://ollama.com/) and run `ollama pull qwen3:4b` for the default setup.
- **Hosted model** — Configure [OpenRouter or Groq](docs/reference.md#model-configuration) in `.env` and restart the API. Hosted providers receive the incident and selected telemetry.

Open [localhost:3000](http://localhost:3000), sign up, and go to **Incidents**. Create an incident using `small_lab`, then run **Guarded** to inspect the evidence.

## Ground truth review

Import Windows recordings from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) with the virtual environment active.

```bash
python -m scripts.bulk_otrf ingest
```

```mermaid
flowchart LR
    A[OTRF recordings] --> B[Group by host]
    B --> C[Review process evidence]
    C -->|Pilot| D[Run pilot]
    C -->|Approve| E[Run approved cases]
    C -->|Reject| F[Excluded]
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
