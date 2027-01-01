"""Offline regression cases for evidence ranking and enforcement."""
import pytest

from backend.guardrail.answer import Answer
from backend.guardrail.guard import enforce
from backend.guardrail.techniques import actions, candidate_text, candidates, lineage
from backend.guardrail.validator import validate


def process(cmd, **fields):
    return dict(dict(ref="e1", process_guid="root", event_type="process",
                     image=cmd.split()[0], command_line=cmd), **fields)


@pytest.mark.parametrize("cmd,expected", [
    ("net.exe user", "T1087.001"),
    ("net.exe user /domain", "T1087.002"),
    ("NET1.exe localgroup", "T1069.001"),
    ("net.exe group", "T1069.002"),
    ("powershell.exe -EncodedCommand value", "T1059.001"),
])
def test_top_candidate(cmd, expected):
    assert candidates([process(cmd)], "root", limit=1)[0][0] == expected


@pytest.mark.parametrize("cmd", ["net.exe user name /add", "net.exe group name /delete",
                                 "example.exe net.exe user", "net.exe user | other"])
def test_not_a_simple_query(cmd):
    assert not actions(process(cmd))


def test_only_trusted_fields_from_visible_tree():
    rows = [process("net.exe user PRIVATE", ref="e3", process_guid="c", parent_process_guid="b"),
            process("app.exe", ref="e2", process_guid="b", parent_process_guid="root"),
            process("app.exe"), process("net.exe group", ref="e4", process_guid="other"),
            process("net.exe group", ref="e5\nPRIVATE")]
    assert lineage(rows, "root") == {"root", "b", "c"}
    assert candidates(rows, "root") == candidates(rows[::-1], "root")
    hints = candidate_text(rows, "root")
    assert "T1087.001" in hints and "(e3)" in hints
    assert "PRIVATE" not in hints and "(e4)" not in hints
    assert not candidates(rows, "missing") and not candidates(rows, None)


def answer(key, claims=()):
    return Answer(verdict="MALICIOUS", confidence=0.8, summary="review",
                  techniques=[dict(id=key, events=["e1"])], claims=list(claims))


@pytest.mark.parametrize("row,key,code", [
    (process("net.exe user"), "T1087.002", "technique_scope"),
    (process("app.exe cmd.exe"), "T1059.003", "technique_shell"),
    (process("app.exe", event_type="network", dest_port=443), "T1071.001", "technique_protocol"),
    (process("app.exe", event_type="module", target_object="a.dll"), "T1574.001", "technique_module"),
])
def test_insufficient_evidence(row, key, code):
    assert code in {v.code for v in validate(answer(key), [row], anchor="root")}


def test_unrelated_shell_and_dependent_claim_are_removed():
    rows = [process("powershell.exe", process_guid="other"), process("app.exe", ref="e2")]
    a = answer("T1059.001", [dict(subject_type="Process", subject="other", relation="exhibits",
                                  object_type="Technique", object="T1059.001", event="e1")])
    assert not validate(a, rows)
    problems = validate(a, rows, anchor="root")
    assert {v.code for v in problems} == {"technique_unrelated", "claim_technique_missing"}
    accepted, dropped = enforce(a, problems, rows)
    assert len(dropped) == 3 and accepted.verdict == "INSUFFICIENT_EVIDENCE"


def test_registry_parent_is_not_the_recorded_value():
    rows = [process("reg.exe", event_type="registry", target_object=r"HKLM\Software\App\Setting")]
    a = answer("T1112", [dict(subject_type="Process", subject="root", relation="modified",
                              object_type="RegistryKey", object=r"HKLM\Software\App", event="e1")])
    assert {v.code for v in validate(a, rows, anchor="root")} == {"claim_exact_target"}
    a.claims[0].object = rows[0]["target_object"]
    assert not validate(a, rows, anchor="root")


def test_transfer_requires_linked_evidence_and_orders_opaque_activity():
    shell = process("pwsh.exe -EncodedCommand sample")
    network = process("pwsh.exe", ref="e2", event_type="network", dest_ip="192.0.2.1")
    file = process("pwsh.exe", ref="e3", event_type="file", target_object="sample.txt")

    def ids(*events):
        return [key for key, _, _ in candidates(events, "root")]

    assert ids(shell, network, file)[0] == "T1105"
    assert "T1105" not in ids(shell, file, network)
    assert "T1105" not in ids(shell, network, dict(file, process_guid="other"))
    assert "T1105" not in ids(process("pwsh.exe"), network, file)
    fetch = process("pwsh.exe Invoke-WebRequest https://example.invalid/report")
    assert "T1105" not in ids(fetch)
    assert ids(fetch, network)[0] == "T1105"
    assert "T1105" not in ids(fetch, dict(network, process_guid="other"))


def test_registry_hint_distinguishes_state_from_policy():
    state = process("app.exe", event_type="registry", target_object=r"HKLM\Software\App\LastRun")
    assert not actions(state)
    assert actions(dict(state, target_object=r"HKLM\Software\Policies\App\Enabled")) == ["T1112"]


def test_wmi_prompt_pairs_only_a_visible_direct_child():
    provider = process("WmiPrvSE.exe")
    child = process("app.exe PRIVATE", process_guid="child", parent_process_guid="root", ref="e2")
    hints = candidate_text([child, provider], "root")
    assert "provider (e1) launched a child (e2)" in hints and "PRIVATE" not in hints
    for updates in ({"ref": "e2 PRIVATE"}, {"parent_process_guid": "other"}, {"image": "conhost.exe"}):
        assert "launched a child" not in candidate_text([provider, dict(child, **updates)], "root")
