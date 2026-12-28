# Phase 1.9 benchmark results

December 29, 2026 · Free Nemotron · One pass per cohort

**Warrant found more expected techniques, but still struggled to distinguish suspicious from malicious activity.** It correctly classified all 22 malicious default cases and all six malicious pilot cases. On the pilots, it correctly classified only one of 11 suspicious cases.

## Comparison with the frozen run

Each arrow goes from the [frozen reference](reliability.md) to the new guarded answer. Cases are paired by capture and scenario name. Both runs used `openrouter/nvidia/nemotron-3.5-super-vl:free`, with classic repair on the default set and adaptive repair on the pilots.

| Measure | Default · 56 cases | OTRF pilot · 17 cases |
|---|---:|---:|
| Correct verdicts | 46 → 47 | 7 → 7 |
| Verdict accuracy | 82.1% → 83.9% | 41.2% → 41.2% |
| Failed answers | 2 → 0 | 1 → 0 |
| Abstentions | 1 → 0 | 0 → 0 |
| Exact technique precision | 82.4% → 77.5% | 39.1% → 47.8% |
| Exact technique recall | 84.8% → 93.9% | 52.9% → 64.7% |
| Matched / extra / missed IDs | 28 / 6 / 5 → 31 / 9 / 2 | 9 / 14 / 8 → 11 / 12 / 6 |

Five default verdicts became correct and four became incorrect. On the pilot set, the same seven cases were correct in both runs. Exact counts pool technique IDs across cases and exclude accepted alternatives from extras.

## Where the verdicts went wrong

| Expected → predicted | Default | OTRF pilot |
|---|---:|---:|
| Benign → malicious | 0 of 21 | No benign labels |
| Benign → suspicious | 3 of 21 | No benign labels |
| Suspicious → malicious | 4 of 13 | 9 of 11 |
| Suspicious → benign | 2 of 13 | 1 of 11 |
| Malicious → benign or suspicious | 0 of 22 | 0 of 6 |

At a threshold that flags either suspicious or malicious activity, the default set had three false positives and two false negatives. The pilots had one false negative. These pilot labels are provisional.

## What the guardrail changed

In the current run, no verdict changed between draft and guarded answer on the two original cohorts. The guardrail changed technique selections and the evidence used to justify them.

| Cohort | Stage | Supported observations | Unmatched | Unscored | Matched / extra / missed IDs |
|---|---|---:|---:|---:|---:|
| Default | Draft | 146 | 20 | 27 | 31 / 12 / 2 |
| Default | Guarded | 153 | 0 | 20 | 31 / 9 / 2 |
| Pilot | Draft | 56 | 4 | 26 | 7 / 20 / 10 |
| Pilot | Guarded | 58 | 0 | 24 | 11 / 12 / 6 |

The raw-record check found no unmatched observations after enforcement. It could not score 44 others. A match confirms that the record supports the observation. It does not establish intent.

## Repair policy on identical drafts

Adaptive replay reused the classic run’s saved replies on all 56 default cases. It generated no new requests. Every verdict stayed the same. One case gained an extra technique ID.

| Measure | Classic | Adaptive replay |
|---|---:|---:|
| Requests used | 85 | 72 |
| Repair rounds | 27 | 14 |
| Input and output tokens | 896,768 | 740,616 |
| Correct verdicts | 47 | 47 |
| Exact precision | 77.5% | 75.6% |
| Exact recall | 93.9% | 93.9% |
| Supported / unmatched / unscored observations | 153 / 0 / 20 | 152 / 0 / 18 |

Adaptive repair would have saved 15.3% of requests and 17.4% of tokens. The small precision loss warrants another paired run before changing policy.

## Separate benign controls

All six provisional OTRF controls were classified as benign before and after adaptive enforcement. None received a technique label. The check retained 24 supported observations and removed one unmatched observation. These labels describe individual processes in mixed recordings. Six cases are too few to estimate a general false alarm rate.

## Free model usage

| Cohort | Requests | Input tokens | Output tokens | Truncated replies | Experiment ID prefix |
|---|---:|---:|---:|---:|---|
| Default | 85 | 575,135 | 321,633 | 8 | `03085541b890` |
| Pilot | 29 | 446,756 | 157,267 | 1 | `14f1ecc3726b` |
| Controls | 6 | 125,965 | 13,166 | 0 | `0b6cddac9dd5` |

All 79 cases returned usable answers. The 120 recorded responses include nine truncations. Counts exclude quota refusals, the key check, the offline adaptive replay and the separate local diagnostic. Free quota pauses split the run across multiple days.

## Separate local diagnostic

The interrupted MLX Qwen3 4B Instruct 2507 four-bit run covered only the first 11 default cases. It matched eight verdicts before enforcement and one after. Seven guarded answers abstained. A diagnostic on the first 10 drafts restored braces around process GUIDs only when the full identifier matched the cited event. This reduced value mismatch violations from 119 to 30. Other claim and technique errors remained. The check did not change the benchmark or the validator.

## Interpretation and next test

- Prioritize the suspicious verdict boundary. Review the nine escalated pilot cases and compare them with similar benign activity. Keep uncertain labels separate until independently reviewed.
- Test process GUID formatting on held-out cases while preserving event identity and parent/child direction checks.
- Repeat the paired experiment before attributing gains to a pipeline change. Each run sampled the model once, the frozen run predates deterministic event ordering, and its exact prompts and provider weights are unavailable.

See the [evaluation protocol](evaluation.md) for scoring, matching and replay. The comparison used the frozen report digests in [Reproducible evaluations](reliability.md). The free OpenRouter endpoint received benchmark prompts. This report excludes telemetry, model replies and checkpoints.
