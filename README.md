![Warrant — Check AI claims against Sysmon events](docs/header.svg)

Warrant checks AI incident reports against Windows Sysmon events.

- Trace claims and MITRE ATT&CK techniques to the events the model cited.
- See what the model corrected and what Warrant removed.
- Compare the original and guarded verdicts on the same evidence.

[Quick start](#quick-start) · [Review dashboard](#ground-truth-review) · [Evaluation](#evaluation)

## How it works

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

- **Baseline** keeps the model’s first answer.
- **Guarded** checks that draft, allows up to two repairs, and updates the verdict if the remaining evidence requires it.

For example, if PowerShell starts a browser, Warrant flags a claim that the browser started PowerShell.

[Evidence graph](docs/screenshots/landing-graph.png) · [Incident screenshot](docs/screenshots/run-page.png) · [Validation rules](docs/reference.md#validation-rules)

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

### Try a sample incident

1. Open [localhost:3000](http://localhost:3000) and sign up.
2. In **Incidents**, create an incident using `small_lab`.
3. Run **Guarded** and inspect the claims and cited events.

## Ground truth review

Review process activity from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) before using it to score a model.

```mermaid
flowchart LR
    A[OTRF recordings] --> B[Group by host]
    B --> C[Review process evidence]
    C -->|Pilot| D[Run pilot]
    C -->|Approve| E[Run approved cases]
    C -->|Reject| F[Excluded]
```

1. Import the recordings with `.venv/bin/python -m scripts.bulk_otrf ingest`.
2. [Enable operator access](docs/reference.md#operator-access) on macOS or Linux and restart the API.
3. Open **Ground truth**, inspect the events, and record your decision.

![Dark-mode review queue with a selected process, ATT&CK mapping and decision form](docs/screenshots/review-queue-dark.png)

[Evidence inspector](docs/screenshots/review-evidence-dark.png) · [Run setup](docs/screenshots/review-launch-dark.png) · [Review guide](docs/evaluation.md#ground-truth-dashboard)

## Evaluation

- **Default benchmark** — 56 scenarios covering 22 malicious, 21 benign, and 13 suspicious cases.
- **OTRF runs** — Choose **Run evaluation** in **Ground truth**. Pilot and approved cases are scored separately.
- **Results** — Open **Evaluation** to compare verdict accuracy, technique precision and recall, and evidence support.

Hosted runs may incur charges.

[Phase 2.1 results](docs/phase-2.1.md) · [Benchmark guide](docs/evaluation.md) · [Datasets](docs/reference.md#captures) · [Project layout](docs/reference.md#layout) · [Landing page](docs/screenshots/landing.png)

## Tests

| Suite | Command |
| --- | --- |
| Backend | `.venv/bin/python -m pytest -q` or `.venv\Scripts\python.exe -m pytest -q` on Windows |
| Frontend | `npm --prefix frontend test` |

[MIT License](LICENSE)
