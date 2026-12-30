# Phase 2.1 · ATT&CK evidence review

December 31, 2026 · 79 paired cases · Free Nemotron

**Correct verdicts rose from 67/79 to 69/79 (84.8% to 87.3%).** The pilot accounted for all of the net improvement in technique matching. The default set missed one more required ID and flagged more benign cases as suspicious.

## Guarded results

Each column compares Phase 2.0 → Phase 2.1.

| Metric | Default · 56 | OTRF pilot · 17 | Benign controls · 6 | All · 79 |
|---|---:|---:|---:|---:|
| Correct verdicts | 47 → 48 | 14 → 15 | 6 → 6 | 67 → 69 |
| Accuracy | 83.9% → 85.7% | 82.4% → 88.2% | 100% → 100% | 84.8% → 87.3% |
| Exact precision | 75.7% → 75.0% | 40.9% → 72.7% | — | 62.7% → 74.1% |
| Exact recall | 84.8% → 81.8% | 52.9% → 94.1% | — | 74.0% → 86.0% |
| Matched IDs | 28 → 27 | 9 → 16 | 0 → 0 | 37 → 43 |
| Extra IDs | 9 → 9 | 13 → 6 | 0 → 0 | 22 → 15 |
| Missed IDs | 5 → 6 | 8 → 1 | 0 → 0 | 13 → 7 |

Precision and recall use pooled ID counts. The controls had no required or predicted IDs.

- **Default** — Five verdicts improved and four regressed. Suspicious cases dismissed as benign fell from four to one. Benign cases flagged suspicious rose from three to five. Two suspicious cases still received malicious verdicts.
- **Pilot** — One verdict improved and none regressed. The two remaining errors were suspicious cases classified as malicious.
- **Across cohorts** — Both phases correctly classified all 28 malicious cases. Neither classified a benign case as malicious. First drafts in Phase 2.1 got 49 default, 11 pilot and six control verdicts right.

## Where technique matching fell short

- The default set met the 85% verdict target and missed the 85% precision and 90% recall targets. Four old misses were resolved, one persisted and five new misses appeared. Eight extra IDs disappeared and eight new ones appeared.
- Three of the six default misses involved T1105. The others were T1548.002, T1003.004 and T1562.002. The logging case retained its frozen T1562.002 label. Warrant predicted T1685.001, which counted as both a missed required ID and an extra prediction.
- The pilot cleared its 80% verdict, 65% precision and 70% recall targets. Seven misses disappeared. T1685.001 was the only remaining miss. T1112 accounted for three of six extras.

**Next review** — Check the T1105 evidence and logging label with an analyst. Test any changes on unseen benign and suspicious cases before expanding automatic decisions.

## Evidence and model usage

| Measure across 79 cases | Phase 2.0 | Phase 2.1 |
|---|---:|---:|
| Supported observations | 224 | 181 |
| Unmatched observations | 1 | 0 |
| Unscored observations | 51 | 60 |
| Failed cases | 0 | 0 |
| Recorded calls by cohort, default / pilot / controls | 61 / 22 / 6 | 62 / 17 / 6 |
| Total calls, including repairs | 89 | 85 |
| Repair calls | 7 | 4 |
| Reported input / output tokens | 821,493 / 342,814 | 745,285 / 311,876 |
| Summed call time | 5,910 s | 4,451 s |

The zero-unmatched target was met. Warrant also produced 43 fewer supported observations and nine more unscored observations, so the result does not establish better evidence coverage.

Phase 2.1 recorded 43 calls on the primary key and 42 on the secondary key. Two drafts were truncated and recovered. Call counts exclude quota refusals. Workers ran concurrently, so summed call time differs from elapsed time.

Phase 2.1 experiment fingerprints start with `eaf5f54f0479` (default), `1314ccf2452e` (pilot) and `444d6de08768` (controls).

## How to read the results

- Both phases used `openrouter/nvidia/nemotron-3.5-super-vl:free` and selective repair. Phase 2.1 used both configured keys. It resumed 21 saved cases and finished 58 more. No Phase 2.0 responses were reused.
- The comparison pairs each capture and scenario by name. It checks the dataset fingerprints, verdict labels, required IDs and optional IDs. Optional IDs count neither for nor against the score. Each required ID counts once per case.
- Phase 2.1 ranks Windows ATT&CK candidates from the alerted process tree and checks citations before accepting a technique. A connection alone cannot establish an application protocol. A library load alone cannot establish DLL hijacking.
- The rules were developed using errors on these same cases. The pilot labels remain provisional. A single pass cannot separate model variation from the effect of the changes or establish performance on unseen recordings.

See the [comparison guide](evaluation.md#phase-21-technique-review) and [Phase 2.0 report](phase-2.0.md). Raw telemetry, model responses and checkpoints stay local.
