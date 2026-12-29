# Phase 2.0 · Verdict calibration

December 29, 2026 · Free Nemotron · One fresh pass and one paired replay

**Pilot verdicts improved from 7/17 to 14/17. Default verdicts held at 47/56.** Exact technique precision and recall declined on both sets in the fresh run. Keep selective repair optional while investigating the missed techniques.

## Fresh run against Phase 1.9

Each arrow compares guarded answers on identical capture and scenario pairs. Both runs used `openrouter/nvidia/nemotron-3.5-super-vl:free`. Phase 1.9 used classic repair on the default set and adaptive repair on the pilots. The fresh Phase 2.0 run used selective repair, so model variation and repair policy both affect the comparison.

| Metric | Default · 56 cases | OTRF pilot · 17 cases |
|---|---:|---:|
| Correct verdicts | 47 → 47 | 7 → 14 |
| Accuracy | 83.9% → 83.9% | 41.2% → 82.4% |
| Exact technique precision | 77.5% → 75.7% | 47.8% → 40.9% |
| Exact technique recall | 93.9% → 84.8% | 64.7% → 52.9% |
| Matched / extra / missed IDs | 31 / 9 / 2 → 28 / 9 / 5 | 11 / 12 / 6 → 9 / 13 / 8 |
| Requests | 85 → 61 | 29 → 22 |

- **Default.** Six cases became correct and six became incorrect. Of the 13 suspicious cases, two were escalated to malicious and four were dismissed as benign. Three of 21 benign cases were flagged suspicious and none were called malicious.
- **Pilots.** Seven verdicts became correct and none became incorrect. Three suspicious cases were still called malicious. None were dismissed as benign. The pilot has no benign cases.
- **Malicious cases.** All 22 default and six pilot cases were classified as malicious. Neither cohort had a failed answer or an abstention.
- **Within the fresh run.** First answers matched 46 default and eight pilot labels. Guarded answers matched one more default and six more pilot labels.

## Evidence and confidence

| Fresh cohort | Supported / unmatched / unscored, draft → guarded | Confidence coverage | Brier score | Expected calibration error |
|---|---|---:|---:|---:|
| Default | 152 / 27 / 33 → 152 / 1 / 30 | 35/56 | 0.151 | 11.7% |
| Pilot | 48 / 7 / 22 → 48 / 0 / 21 | 6/17 | 0.305 | 30.7% |

The remaining unmatched observation named a parent registry key. The validator accepts that relationship, but the raw-record audit requires an exact target. The scoring rule was kept unchanged.

The table scores only guarded answers with a confidence value. Warrant clears confidence when it changes the answer locally. With only six scored pilot cases, improved verdict accuracy does not establish reliable confidence estimates.

## Controls and model usage

All six provisional benign controls were classified as benign in both phases. On the fresh controls, the guardrail preserved 24 supported observations and removed two unmatched observations. No technique was claimed.

The fresh benchmark used both authorized keys on fixed case partitions (44 and 45 recorded responses). All 79 cases returned usable answers. Three drafts hit the output limit and recovered on retry. Total requests fell from 120 to 89, a 25.8% reduction. Do not attribute the entire difference to repair policy because the drafts varied.

| Cohort | Input tokens | Output tokens | Live experiment prefix | Paired replay prefix |
|---|---:|---:|---|---|
| Default | 349,218 | 204,402 | `d1c1546a7d30` | `09df6e2619b2` |
| Pilot | 346,308 | 121,903 | `b3fce645c31a` | `00e44624c7ab` |
| Controls | 125,967 | 16,509 | `e3ef87717201` | `ca17375871e3` |

## What the replay isolates

Replaying the [Phase 1.9](phase-1.9.md) replies held drafts, repair requests, evidence and labels constant. Each replay verified prompt hashes and preserved the original technique sets. It changed four default verdicts and seven pilots. All eleven changes corrected errors on these labels. The six benign controls were unchanged.

| Guarded verdict error | Phase 1.9 | Phase 2.0 replay |
|---|---:|---:|
| Default · suspicious called malicious | 4 | 1 |
| Default · suspicious dismissed as benign | 2 | 1 |
| Default · benign flagged suspicious | 3 | 3 |
| Pilot · suspicious called malicious | 9 | 3 |
| Pilot · suspicious dismissed as benign | 1 | 0 |

All 28 malicious cases retained their verdicts. The replay did not change technique precision or recall. It reused the original 120 responses and consumed no new requests.

## Label review and limits

The audit covered all nine default and ten pilot misses from Phase 1.9. No label changed. In particular, an administrative query or a tool invocation can establish activity without establishing intent. The remaining replay errors included service and driver activity, an ambiguous export, persistence, remote administration and a library launch. The provisional pilot labels need independent analyst review.

- The rules were developed from Phase 1.9 errors. Both the replay and the fresh run reuse those cases. Neither establishes out-of-sample accuracy.
- Four additional process anchors from four distinct recordings were held out after the policy was frozen. They were checked locally with hypothetical benign and malicious inputs. The policy left all eight inputs unchanged, including both extremes for the two ambiguous cases. This shows a coverage gap. No live model evaluated these four cases.
- The two benign controls in this local check are separate from the six original controls. All labels apply to the anchor process, not an entire recording.
- Next, independently adjudicate ambiguous cases and test on unseen recordings before expanding automatic verdict changes. Review extra technique claims separately from intent.

See the [evaluation protocol](evaluation.md#phase-20-verdict-calibration) for replay, confidence scoring and the offline holdout check.
