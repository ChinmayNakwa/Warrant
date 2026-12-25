import json

from backend.guardrail.benchmark import fact_counts, fact_summary, raw_support
from backend.guardrail.evaluation import CAPTURES_ROOT, run_evaluation
from backend.guardrail.metrics import ScenarioResult, summarize
from backend.llm import ModelError


def test_reference_counts_omissions_duplicates_and_wrong_citation():
    ref = [dict(event="e2", subject=["parent"], relation="spawned", object=["child", "child.exe"])]
    correct = dict(event="e2", subject="Parent", relation="spawned", object="child.exe")
    counts = fact_counts(ref, {"claims": [correct, correct, dict(correct, event="e1")]})
    assert counts == dict(matched=1, unmatched=1, duplicates=1, missed=0)
    assert fact_summary([counts])["precision"] == 0.5
    empty = fact_summary([fact_counts(ref, None)])
    assert empty["recall"] == empty["f1"] == 0
    assert empty["precision"] is None
    assert fact_summary([]) is None


def test_direct_audit_rejects_reversed_direction_and_non_exact_path():
    raw = {"e1": {"System": {"EventID": 1}, "EventData": {
        "ParentProcessGuid": "a", "ProcessGuid": "b"}},
        "e2": {"System": {"EventID": 11}, "EventData": {
            "ProcessGuid": "b", "TargetFilename": r"C:\Logs\June\item.txt"}}}
    c = dict(event="e1", subject="a", relation="spawned", object="b")
    claims = [c, dict(c, subject="b", object="a"), dict(c, relation="exhibits"),
              dict(event="e2", subject="b", relation="wrote", object=r"C:\Logs\June")]
    assert raw_support({"claims": claims}, raw) == dict(supported=1, unmatched=2, unscored=1)


def test_failed_benign_query_does_not_earn_perfect_scores():
    score = summarize([[ScenarioResult("a", "b", "BENIGN", (), (), "FAILED", ())]])
    assert score["precision"]["mean"] == score["recall"]["mean"] == 0


def test_context_lab_all_arms_and_label_isolation(client):
    labels = json.loads((CAPTURES_ROOT / "context_lab" / "labels.json").read_text())["scenarios"]
    assert len({s["anchor_process_guid"] for s in labels}) == 24
    calls = []

    def complete(system, prompt):
        assert all(s["description"] not in prompt for s in labels)
        assert "reference_facts" not in prompt
        calls.append(prompt)
        if "<<<DRAFT " in prompt:
            assert "PROBLEMS:" not in prompt
            raise ModelError("unavailable")
        return '{"verdict":"SUSPICIOUS","confidence":0.5}'

    doc = run_evaluation(complete, model="test", repeats=1,
                         capture_names=("context_lab",), include_self_review=True)
    assert len(calls) == 48
    assert doc["arms"]["self_review"]["missing_answers"] == 24
    assert doc["arms"]["self_review"]["model_calls"] == 48
    for name in ("baseline", "filtered", "enforce_only", "guarded"):
        arm = doc["arms"][name]
        assert arm["reference_facts"]["missed"] == 48
        assert arm["reference_facts"]["f1"] == 0
        assert arm["verdict_accuracy"]["mean"] == 0.5
        assert arm["vs_baseline"]["precision"]["ci95"] == [0, 0]
        assert arm["model_calls"] == 24
        assert arm["by_dataset"]["context_lab"]["confusion"]["BENIGN"] == {"SUSPICIOUS": 12}
        assert arm["by_dataset"]["context_lab"]["exact_techniques"]["missed"] == 3


def test_all_context_references_have_visible_support_and_blind_review_can_recover_them(client):
    def reviewer(system, prompt):
        if "<<<DRAFT " not in prompt:
            return '{"verdict":"SUSPICIOUS","confidence":0.4}'
        block = prompt.split("<<<UNTRUSTED_DATA id=", 1)[1].split(">>>", 1)[1]
        events = [json.loads(line) for line in block.split("<<<END_UNTRUSTED_DATA", 1)[0].strip().splitlines()]
        parent, actor, event = events
        assert actor["parent_process_guid"] == parent["process_guid"]
        relation, target = {
            "file": ("wrote", "File"), "network": ("connected_to", "Network"),
            "registry": ("modified", "RegistryKey"), "module": ("loaded", "File"),
            "dns": ("resolved", "Network"),
        }[event["event_type"]]
        claims = [
            dict(subject_type="Process", subject=parent["process_guid"], relation="spawned",
                 object_type="Process", object=actor["process_guid"], event=actor["ref"]),
            dict(subject_type="Process", subject=event["process_guid"], relation=relation,
                 object_type=target, object=event.get("dest_ip") or event.get("target_object"),
                 event=event["ref"]),
        ]
        return json.dumps(dict(verdict="SUSPICIOUS", confidence=0.5, claims=claims))

    arms = run_evaluation(reviewer, model="script", repeats=1, capture_names=("context_lab",),
                          include_self_review=True)["arms"]
    assert arms["self_review"]["reference_facts"]["matched"] == 48
    assert arms["self_review"]["reference_facts"]["f1"] == 1.0
    assert arms["self_review"]["raw_support"]["supported"] == 48
    assert arms["guarded"]["reference_facts"]["recall"] == 0.0
