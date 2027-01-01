# Warrant evaluation protocol, version 2

[Phase 2.2 results](phase-2.2.md) cover the 79 paired cases and eight unseen recordings.

[Phase 2.1 results](phase-2.1.md) compare exact ATT&CK matches and verdicts across 79 cases.

[Phase 2.0 results](phase-2.0.md) cover verdict calibration, fresh inference and paired replay.

[Phase 1.9 results](phase-1.9.md) compare the frozen run, free Nemotron rerun and paired adaptive replay.

## Run the benchmark

Use a separate terminal with the backend virtual environment active. The
evaluator resets its dedicated account, so use an isolated database.

```bash
export WARRANT_DATABASE_URL=sqlite:///./data/benchmark.db
python -m alembic upgrade head
python -m backend.guardrail.evaluation --captures small_lab --repeats 1
```

Omit `--captures small_lab` to run all 56 default scenarios. Use `--model`
to override the model for the configured provider. Add `--self-review`
for an extra request per answered scenario per repeat. The CLI writes
reports to `data/evaluation/`. Copy reports you want to keep before
reusing the same model and policy with a different subset.

## Design

Run all methods on the same model draft and evidence slice. Never include
the scenario name, rationale, expected outcome or reference facts in the
prompt. Only the alert, anchor and selected telemetry go to the provider.
The alert text should be reviewed for leakage whenever a new case is added.

| Method | Intervention after the first valid JSON answer |
| --- | --- |
| First answer | None. All methods share up to one retry for structural errors. |
| Literal filter | Require cited events to exist and both values to appear literally. No type, direction or ATT&CK checks. Preserve the verdict. |
| Enforcement only | Apply Warrant's deletion and verdict rules without repair. |
| Blind self-review | With `--self-review`, ask for one revision without validation results. Count invalid or unavailable reviews as missing. |
| Guarded | Give rule feedback for up to two rounds by default, then enforce. |

Calls in each row are the estimated standalone request count, including
shared calls. Do not add rows. Actual calls equal guarded calls plus one
for each attempted blind review. Guarded time excludes the separate controls.
The self-review arm is a different intervention budget, not a cost-matched
comparison. No measured answer is substituted for another method's failure.

## What to measure

1. **Outcome labels.** Report exact verdict accuracy and the confusion
   matrix by dataset. The original 32 cases and the new 24 are different
   populations. Report them separately before pooling. "Detection" includes
   suspicious and malicious labels and predictions. False alarm counts only a
   benign case called malicious. Inspect the confusion matrix for other errors.
2. **Technique accuracy.** The original macro metrics allow related
   ATT&CK identifiers and credit correct empty lists. A failed response gets
   zero precision and recall. Also inspect `arms.*.by_dataset.*.exact_techniques`
   for strict micro scores using literal IDs. Optional accepted IDs are neutral.
   Empty cases add no true positives to the strict counts.
3. **Reference facts.** Only context_lab has predeclared reference sets.
   Each three-event slice contains parent creation, child creation and one
   observation. Match the cited event, directed relation and case-insensitive
   entity aliases. Treat dropped_by as the inverse of wrote. Score entity
   types separately through the validator. Duplicate hits never earn extra
   credit. Micro precision is matched / (matched + unmatched), recall is
   matched / (matched + missed), and F1 is their harmonic mean. No claims
   means undefined precision and zero recall and F1. A missing response
   misses all its reference facts. No annotations means no score.
   Additional claims outside the reference set count as unmatched, even
   when plausible. These are synthetic reference matches, not human ratings.
4. **Direct raw evidence.** Compare observations against the cited original
   Sysmon JSON, independently of RDF, SHACL and the normalized event fields.
   This checks exact direction and event-specific fields for process starts,
   network connections, module loads, process opens, writes, registry changes
   and DNS. Count reads, authentication, injection and technique attribution
   separately as unscored. A broader registry path may be valid but fail
   exact matching. Report supported, unmatched and unscored counts together.
5. **Rule diagnostics.** Revalidate the final answer instead of assuming it
   passed. Rule conformance measures compliance only. Neither this check
   nor the field comparisons establish the truth of free-text summaries.
6. **Uncertainty.** Each arm reports changes from the first answer in
   `vs_baseline`. Average repeats per scenario, then bootstrap paired scenario
   differences with 2,000 draws and fixed seed 724. Intervals are descriptive.
   Cases from one capture and matched synthetic pairs may be correlated.
   A zero-width interval does not prove equivalence. Repeat at least three
   times for model variability and report missing answers and quotas.

## Interpretation and review

The new capture deliberately contrasts ambiguous administration with routine
activity. Its event fields are synthetic and command lines are abbreviated.
The labels encode experimental judgments about missing context. Do not
interpret them as independently adjudicated incident truth. Keep the 12
pairs together if splitting this dataset for tuning. Freeze the evaluation
cases before changing prompts or validation rules.

For independent analyst review, randomize and blind method names. Have two
reviewers inspect raw events and separately mark each claim supported,
contradicted or indeterminate. Ask them to record omitted material facts,
resolve disagreements before revealing the method and report agreement.
This review has not been performed. Avoid claims of hallucination elimination
or generalization from the automated checks alone.

## Adaptive repair and live monitoring

New guarded runs default to adaptive repair. When all remaining problems
belong to one claim and another claim remains, Warrant drops the affected
claim locally. It clears the original confidence and summary as with other
enforcement. Last-claim, technique and verdict problems still go to the model.
Set WARRANT_REPAIR_POLICY=classic to send every failing draft for repair.
Compare policies on the same cases before claiming any accuracy or cost gain.

The live runner targets the free OpenRouter Nemotron endpoint on macOS/Linux.
Run `python -m backend.guardrail.live resume` in the repository root.
It uses an isolated SQLite database and stores private case checkpoints,
model responses and the pinned policy under data/evaluation/live. Keep
this directory private. The report command replays cached responses offline.
The runner checks for a manual pause before every new request and respects
provider reset times. A file lock prevents overlapping runners. A local
scheduler must invoke resume after a quota reset.

The Evaluation page polls progress every 15 seconds and reports every minute.
Scores refresh after the runner stops or completes. To enable controls,
sign in, expand Read-only access and set WARRANT_EVALUATION_OPERATOR in
the backend .env to the trusted account ID shown there. Restart the backend.
Manual pause prevents scheduled starts until an operator resumes.

## OTRF process review

Use the project root and an active backend virtual environment. Stage the
full pinned corpus first. The following commands use a dedicated SQLite
database because evaluation resets the evaluation account.

```bash
python -m scripts.bulk_otrf stage
export WARRANT_DATABASE_URL=sqlite:///./data/otrf-eval.db
python -m alembic upgrade head
python -m backend.guardrail.otrf generate
python -m backend.guardrail.otrf inspect --id 22965cfbe86b2c9e17c0c5e1
python -m backend.guardrail.otrf check --status pilot
```

Generation writes one JSON object per unique process start to
`data/otrf/review.jsonl`. Hosts lacking a process start are omitted. The
queue includes command lines and can contain sensitive test data. Keep it
local. The checked-in mapping index contains only OTRF source paths,
record IDs and technique IDs. Refresh it with `python -m scripts.otrf_metadata`
when changing the import revision. This requires GitHub access and PyYAML.

A candidate ID binds the source revision, host, normalized capture digest,
process evidence and upstream mappings. A change requires re-review. Partial
staging supports queue generation. For batch updates and scoring, stage every
recording referenced by the decision ledger. Stale IDs fail closed.

### Review a batch

1. Group candidates by source archive. Select a representative anchor and
   inspect the actual slice, including parent and child activity. Avoid
   counting sibling hosts or repeated starts as independent replications.
2. Compare the command with the recording mapping and the observed action.
   An indicator match is a triage hint. A background process can match too.
   Preserve ambiguous intent as suspicious. Do not infer benign activity from
   missing evidence or assume a requested action succeeded.
3. This workflow supports required techniques observable in the anchor's
   process creation event. The ID must be mapped by OTRF, active on Windows
   and compatible with any configured indicators. Retired IDs are mapped to
   their ontology replacements. Optional accepted IDs do not earn credit.
   Leave unsupported cases pending or reject them. The leakage checks are
   heuristic. Inspect the full slice before using a hosted provider.
4. Write a JSON array containing only changed decisions. Copy IDs from the
   queue. Include a reviewer and a specific evidence rationale. Use
   `approved` only after independent review. For example, this is a
   provisional decision for the included pilot.

```json
[
  {
    "id": "22965cfbe86b2c9e17c0c5e1",
    "status": "pilot",
    "reviewer": "Codex",
    "reason": "Auditpol requests an unconditional audit policy clear after multiple recording-level audit changes.",
    "verdict": "MALICIOUS",
    "techniques": ["T1685.001"]
  }
]
```

Use `rejected` with a reason for an excluded case. A batch replaces the
entries it names in `data/review/otrf_decisions.json`. Other decisions
are retained. Regenerate the queue after updating.

```bash
python -m backend.guardrail.otrf apply --batch tmp/decisions.json
python -m backend.guardrail.otrf generate
python -m backend.guardrail.otrf check --status approved
```

### Run a separate cohort

The following command sends slices to the configured provider and may incur
charges. Use the isolated database from above. Substitute `approved` for
`pilot` once independently reviewed cases are available.

```bash
python -m backend.guardrail.evaluation --otrf pilot --repeats 1
```

Each cohort has its own result filename and dataset metrics. Neither joins
the default 56 cases. The pilot has no benign controls and cannot estimate
false alarms. Recordings with no suitable process anchor or mapping are
underrepresented. Report that selection bias alongside results.

## Ground truth dashboard

Open **Ground truth** in the signed-in sidebar. The queue is built from staged
captures and the decision ledger. A separate CLI generation step is optional.
Use the status totals, search and evidence filters to narrow the queue. Choose
a candidate and open **Evidence** to search and expand individual events.
Switching back to **Decision** preserves the draft for that candidate.
Changing candidates discards unsaved edits. Required techniques must match
the recording and anchor checks. Rejections only require a rationale.

The same `WARRANT_EVALUATION_OPERATOR` account that controls live evaluation
can inspect raw evidence, edit shared decisions and run cohorts. Set it to
the operator's user ID and restart the backend. Other accounts see queue
summaries and run status. Use a single writer when also editing via CLI.

Choose **Run evaluation** to select pilot or approved labels and one to five
repeats. Review the configured model and total before starting. Only one
dashboard job runs at a time. The worker uses a frozen decision snapshot
and a separate SQLite database under the evaluation directory's `review/`
folder. Use **Pause** and **Resume** to keep progress across sessions. **Stop run** interrupts before the next provider request. Stopped
runs do not publish partial results. Completed reports appear in **Evaluation**.
The dashboard worker uses POSIX file locks and requires macOS or Linux.

See [reproducible evaluations](reliability.md) for checkpoint recovery, configuration fingerprints and the frozen reference results.

## Local MLX benchmark on Apple silicon

Use the repository root and a separate Python 3.12 environment. The optional
runner reads local weights and uses its own SQLite database for each cohort.
The download commands need network access. Inference runs offline, regardless
of which provider the app uses. Stage the OTRF hosts before running either
OTRF cohort.

```bash
python3.12 -m venv tmp/local-eval
source tmp/local-eval/bin/activate
python -m pip install -r backend/requirements.txt mlx==0.33.0 mlx-lm==0.32.2 transformers==5.27.1
model=tmp/Qwen3-4B-Instruct-2507-4bit
hf download mlx-community/Qwen3-4B-Instruct-2507-4bit \
  --revision 50d427756c6b1b2fe0c0a10f67fbda1fc8e82c1b --local-dir "$model"
python -m scripts.evaluate_mlx "$model" default
python -m scripts.evaluate_mlx "$model" default --replay-classic
python -m scripts.evaluate_mlx "$model" pilot
python -m scripts.evaluate_mlx "$model" controls
```

- **Default** runs 56 cases with classic repair. Replay scores adaptive repair
  using the same draft and matching repair replies. Any new request stops the
  replay. Calls and timing in replay reports describe the reused requests.
- **Pilot** runs the current pilot decisions with adaptive repair. The frozen
  comparison requires exactly the original 17 cases.
- **Controls** uses six separate, provisional benign anchors from
  `data/review/otrf_controls.json`. These are process labels inside mixed
  recordings. They do not establish that an entire host was benign. The
  review dashboard continues to use the shared decision ledger.
- Rerun the same command to resume. Weight, tokenizer, version and runner
  hashes identify the local model. Reports appear as `results_mlx-*.json`
  under `data/evaluation/`. Keep reports and checkpoints private.

## Compare single-pass reports

Pass a frozen report and a completed run for the same cases. Save the output
locally if scenario names are sensitive.

```bash
python -m scripts.compare_evaluations "$reference" "$current"
```

The comparison pairs cases by capture and name. It rejects label changes,
partial runs, duplicate cases and different slice or repair limits. Check
both model and policy names before interpreting differences. The historical
reports lack prompt and pipeline hashes.

- **Correct** requires an exact verdict. Failures count against accuracy.
- **False alarms** count benign cases marked malicious. Suspicious flags
  are counted separately.
- **Dismissed** counts malicious or suspicious cases marked benign.
  Abstentions and missing predictions are separate.
- **Precision and recall** pool exact technique IDs across the cohort.
  Accepted alternatives incur no penalty. Undefined ratios appear as null.
- **Unmatched observations** have no match in raw records under the scorer.
  Check supported and unscored counts too. Removing all claims could otherwise
  look like an improvement.

## Phase 2.0 verdict calibration

In guarded mode Warrant checks the answer, enforces the evidence rules and then
reviews the verdict against the alerted process tree. The last step can only
change a verdict to **suspicious**. It cannot clear an alert or declare an
attack. The run records the previous verdict and a reason. The old confidence
and summary are cleared when they no longer describe the verdict.

- The policy checks read-only discovery, some administrative operations,
  document or script children, and isolated module loads. It examines parent
  and child relationships, action types and command arguments. It never reads
  a benchmark label. Unrelated nearby processes do not establish intent.
- The rules are deliberately narrow. The slice may omit activity. Process
  names and commands can be misleading. Treat the result as a triage signal.
- Classic and adaptive repair remain available. The optional **selective**
  policy requests at most one evidence revision, only when local enforcement
  would change the verdict or remove all listed techniques. A malformed or
  truncated draft still has its separate retry.

### Repeat the comparison

Use a local copy of the original private checkpoint. The replay checks each
request hash, draft, scenario, dataset, ontology and provider settings. It
allows scoring code to change. A missing or changed request stops the replay.
Historical call counts and timings are reused. No provider is contacted.

```bash
python -m scripts.replay_calibration data/evaluation/checkpoints/p19-default \
  --cohort default --out data/evaluation/results_p20_replay_default.json
python -m scripts.compare_evaluations data/evaluation/results_p19_default.json \
  data/evaluation/results_p20_replay_default.json
```

Use the corresponding checkpoint and report for each of `pilot` and `controls`.
The original checkpoint must have a complete single pass using the same
selected cases. Choose an unused output path for each replay.

For new inference, these commands send the selected telemetry to OpenRouter
and its routed provider. Run them only with data approved for that destination.
The runner pins free Nemotron, uses isolated SQLite databases and stores private
checkpoints under `data/evaluation/checkpoints`. Choose the primary
(`WARRANT_OPENROUTER_API_KEY`) or secondary (`WARRANT_OPENROUTER_API_KEY_2`)
key explicitly. There is no paid fallback. Repeat a command after a quota reset
to resume. The examples run each cohort sequentially.

```bash
python -m scripts.evaluate_nemotron default --checkpoint trial --key primary
python -m scripts.evaluate_nemotron pilot --checkpoint trial --key secondary
python -m scripts.evaluate_nemotron controls --checkpoint trial --key primary
```

### Read confidence scores

**Evaluation → Verdict calibration** shows coverage and two errors for the
first and guarded answers. The Brier score averages squared differences
between confidence and exact verdict correctness (0 or 1). Expected calibration
error averages absolute gaps between accuracy and confidence in five
equal-width bins weighted by their sample counts. Both are lower when better.
Missing values are excluded. Scores on different subsets cannot establish an
improvement without checking coverage.

After staging OTRF, `python -m scripts.check_holdout` tests the rules locally on
separate recordings with hypothetical verdict inputs. It never contacts a
model and does not estimate end-to-end accuracy.

## Phase 2.1 technique review

Open **Evaluation → ATT&CK errors** and choose **First draft** or **Guarded**.
Search by capture, scenario or technique ID. The summary covers all runs
even when the table is filtered. Older reports without optional labels omit
this panel.

- **Missed** means a required ID was absent.
- **Extra** means a predicted ID was neither required nor optional.
- Each ID counts once per case and repeat. A parent ID cannot replace a required sub-technique.

Use the free Nemotron commands above with a fresh checkpoint name for each
experiment. Compare two completed single-pass reports locally.

```bash
python -m scripts.compare_evaluations "$reference" "$current" --fail-on-regression
```

The JSON lists introduced, persistent and resolved errors by case for each
arm. It includes request counts, summed call times and reported tokens when
available. Check the models and repair policies before attributing a change.
Dataset fingerprints must match when both reports include them.

The optional flag exits with code 1 for fewer correct guarded verdicts or
more misses, extras, failed answers, malicious verdicts on benign cases,
benign verdicts on positive cases or unmatched observations. CI runs the
synthetic evidence and comparison tests without sending telemetry. Run the
paired comparison locally because the full reports contain private data.

## Phase 2.2 holdout

The eight provisional labels in [the holdout ledger](../data/review/otrf_unseen.json)
refer to individual processes in eight public OTRF recordings. They are separate
from the 79 benchmark cases and the four earlier offline sensitivity checks.

After staging the pinned OTRF recordings, verify the split locally.

```bash
python -m scripts.check_unseen
```

The check rejects duplicate source paths or archive hashes across the split
and within the holdout. For the merged legacy capture without archive metadata,
it checks for shared process GUIDs. The runner also checks for stale anchors
and potential label leakage before inference.

The next command sends selected telemetry to OpenRouter and its routed provider.
Use only approved data. Choose a fresh checkpoint for a new experiment and
reuse its name to resume after quota resets.

```bash
python -m scripts.evaluate_nemotron unseen --checkpoint trial22 --key secondary
```

Open **Evaluation → Unseen holdout (provisional)** to inspect the results.
Keep this score separate from paired benchmark comparisons. Once reviewed,
these recordings are regression cases for future work. Reserve new recordings
for the next unseen test.
