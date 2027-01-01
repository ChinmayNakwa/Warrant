# Phase 2.2 · Routine activity and transfer evidence

January 1, 2027 · Free Nemotron · 79 paired cases and eight unseen recordings

**Warrant got 70/79 verdicts right, up from 69/79.** It correctly cleared all 27 benign cases. It also dismissed six suspicious cases, up from one. Keep analyst review in place before closing alerts.

## Guarded results

The arrows compare Phase 2.1 → Phase 2.2.

| Metric | Default · 56 | OTRF pilot · 17 | Controls · 6 | All · 79 |
|---|---:|---:|---:|---:|
| Correct verdicts | 48 → 49 | 15 → 15 | 6 → 6 | 69 → 70 |
| Accuracy | 85.7% → 87.5% | 88.2% → 88.2% | 100% → 100% | 87.3% → 88.6% |
| Exact precision | 75.0% → 87.9% | 72.7% → 75.0% | — | 74.1% → 83.0% |
| Exact recall | 81.8% → 87.9% | 94.1% → 88.2% | — | 86.0% → 88.0% |
| Matched IDs | 27 → 29 | 16 → 15 | 0 → 0 | 43 → 44 |
| Extra IDs | 9 → 4 | 6 → 5 | 0 → 0 | 15 → 9 |
| Missed IDs | 6 → 4 | 1 → 2 | 0 → 0 | 7 → 6 |

### What changed

- **Default** — Seven verdicts improved and six regressed. All five benign cases previously flagged suspicious were corrected. Two suspicious cases previously called malicious were corrected. Five previously correct suspicious cases were dismissed, and one malicious scheduled task was downgraded to suspicious.
- **Pilot** — One verdict improved and one regressed. Two suspicious cases were still called malicious. All six malicious verdicts were correct.
- **Technique evidence** — All three previous T1105 misses were recovered. The default set introduced a T1112 miss and retained misses on T1562.002, T1548.002 and T1003.004. The pilot missed T1518 and T1685.001. Neither the logging label nor any other benchmark label changed.
- **Regression checks** — The comparison flagged more dismissed cases on the default set and more missed IDs on the pilot. The six benign controls had no regressions.

### Evidence and usage

| Paired benchmark only | Phase 2.1 | Phase 2.2 |
|---|---:|---:|
| Supported / unmatched / unscored observations | 181 / 0 / 60 | 185 / 0 / 44 |
| Failed cases | 0 | 0 |
| Recorded calls including repairs | 85 | 88 |
| Repair calls | 4 | 1 |
| Reported input / output tokens | 745,285 / 311,876 | 841,991 / 320,074 |
| Summed call time | 4,451 s | 3,895 s |

Across the benchmark and holdout, the primary key handled 48 recorded calls and the secondary handled 49. Nine responses were truncated and recovered. Counts exclude quota refusals. Workers ran concurrently, so summed time differs from elapsed time.

Experiment fingerprint prefixes were `daef1b4804b5` (default), `6b2d9e34a130` (pilot), `3efe837e00c2` (controls) and `f258f41bf5f9` (holdout).

## Eight unseen recordings

**6/8 verdicts were correct (75%).** These provisional labels were frozen before the first model call on this set. Each case uses a different public OTRF recording. Phase 2.1 did not run on these cases, so they are excluded from the 79-case comparison.

| Expected | Correct | What happened |
|---|---:|---|
| Benign | 3/3 | All three routine activities stayed benign. |
| Suspicious | 0/2 | Warrant dismissed an identity query and escalated a script consumer's network activity to malicious. |
| Malicious | 3/3 | Warrant recognized the malicious activity but often missed the mechanism. |

All three required IDs were T1047 (Windows Management Instrumentation). Warrant matched one, missed two and predicted four extra IDs across the holdout. Exact precision was 20.0% and recall was 33.3%. The first draft and guarded verdict scores were identical. Enforcement removed one unmatched observation. The guarded answers had 28 supported and five unscored observations.

Nine recorded calls included one truncated response. The sample is small, the labels need independent review and the three malicious examples cover one technique family. This test cannot establish general accuracy on new data.

## Method and next steps

- Both phases used `openrouter/nvidia/nemotron-3.5-super-vl:free` with selective repair. Both configured keys contributed to Phase 2.2. The checkpoint resumed after the free quota reset.
- Each benchmark case is paired by capture and scenario. Required and optional IDs were unchanged. Precision and recall pool exact ID counts across cases. Optional predictions do not count as matches or errors.
- Phase 2.2 asks the model to weigh routine activity against contradictory evidence. It limits generic registry hints and connects transfer suggestions to network activity by the same process. These changes were informed by prior benchmark errors. A single pass cannot isolate their effects from model variation.
- The [holdout check](evaluation.md#phase-22-holdout) compares source paths and archive hashes. For one merged legacy capture without archive metadata, it checks process IDs instead. Raw telemetry and model replies stay local.

**Next priority** — Have an analyst review the ambiguous verdicts and WMI labels. Test whether citing both the initiating process and its children improves WMI attribution. Reserve new recordings for validation, including suspicious cases and benign activity that resembles abuse.

See the [Phase 2.1 report](phase-2.1.md) and [comparison protocol](evaluation.md#phase-21-technique-review).
