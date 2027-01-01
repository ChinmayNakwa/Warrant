"""Unseen process trees, independent of the benchmark files and their labels."""
import pytest

from backend.guardrail.answer import Answer
from backend.guardrail.calibration import calibrate, confidence_summary


def process(name, args="", guid="root", parent="parent"):
    return dict(event_type="process", ref=guid, image="C:\\Windows\\System32\\" + name,
                process_guid=guid, parent_process_guid=parent, command_line=name + " " + args)


def prediction(verdict="MALICIOUS"):
    return Answer(verdict=verdict, confidence=0.99, summary="original",
                  techniques=[] if verdict == "BENIGN" else [{"id": "T1087", "events": ["root"]}])


@pytest.mark.parametrize("image,args", [
    ("net.exe", "view"), ("reg.exe", "query HKCU"), ("wmic.exe", "cpu get name"),
    ("net1.exe", "accounts"), ("wevtutil.exe", "sl Application /ms:1048576"),
])
def test_ambiguous_admin_action_needs_review(image, args):
    before = prediction()
    result, reason = calibrate(before, [process(image, args)], "root")
    assert result.verdict == "SUSPICIOUS" and reason
    assert result.summary == "" and result.confidence is None
    assert result.techniques == before.techniques and before.confidence == 0.99


@pytest.mark.parametrize("image,args", [
    ("net.exe", "user somebody /delete"), ("reg.exe", "delete HKCU"),
    ("wmic.exe", "process call create"), ("net.exe", "user somebody newvalue"),
    ("wevtutil.exe", "sl Application /e:false"),
])
def test_mutating_actions_are_not_mistaken_for_queries(image, args):
    before = prediction()
    assert calibrate(before, [process(image, args)], "root") == (before, None)


def test_delegate_must_match_query_and_process_tree():
    root = process("net.exe", "view")
    helper = process("net1.exe", "view", "helper", "root")
    unrelated = process("other.exe", "", "other")
    assert calibrate(prediction(), [helper, unrelated, root], "root")[1]
    for extra in (process("child.exe", "", "child", "helper"),
                  dict(event_type="thread", process_guid="helper", ref="t")):
        assert not calibrate(prediction(), [root, helper, extra], "root")[1]
    helper["command_line"] += " /domain"
    assert not calibrate(prediction(), [root, helper], "root")[1]


def test_parent_process_and_anchor_are_required_for_network_review():
    events = [process("excel.exe", guid="parent", parent="other"), process("viewer.exe"),
              dict(event_type="dns", process_guid="root", ref="lookup")]
    result, reason = calibrate(prediction("BENIGN"), events, "root")
    assert reason and result.verdict == "SUSPICIOUS"
    for anchor in ("missing", None):
        assert not calibrate(prediction("BENIGN"), events, anchor)[1]
    events[2]["process_guid"] = "other"
    assert not calibrate(prediction("BENIGN"), events, "root")[1]


def test_confidence_includes_one_and_excludes_missing():
    scores = confidence_summary([(1.0, False), (0.0, False), (None, True), (0.5, True)])
    assert (scores["total"], scores["scored"]) == (4, 3)
    assert scores["brier"] == pytest.approx(1.25/3)
    assert scores["ece"] == pytest.approx(0.5)
    assert confidence_summary([(None, True)])["brier"] is None


@pytest.mark.parametrize("kind,target,args", [
    ("module", r"E:\Removable\plugin.dll", ""),
    ("file", r"C:\Users\Public\share\output.zip", ""),
    ("registry", r"HKCU\Software\Internet Settings\ProxyServer", ""),
    ("network", "", "portable assistance"),
])
def test_review_is_scoped_to_benign_linked_activity(kind, target, args):
    root = process("tool.exe", args)
    parent = process("explorer.exe", guid="parent", parent="shell")
    event = dict(event_type=kind, target_object=target, process_guid="root",
                 ref="activity", dest_ip="192.0.2.3")
    benign = prediction("BENIGN")
    result, reason = calibrate(benign, [root, parent, event], "root")
    assert reason and result.verdict == "SUSPICIOUS" and result.confidence is None
    assert calibrate(benign, [root, parent, dict(event, process_guid="other")], "root")[0] == benign
    # The existing single-module rule applies only when there is no corroboration.
    linked = [root, parent, event, dict(event_type="network", process_guid="root", ref="followup")]
    assert calibrate(prediction(), linked, "root")[0].verdict == "MALICIOUS"


def test_scheduled_archive_is_not_an_interactive_export():
    events = [process("taskeng.exe", guid="parent", parent="scheduler"), process("backup.exe"),
              dict(event_type="file", target_object=r"C:\Users\Public\output.zip", process_guid="root")]
    assert calibrate(prediction("BENIGN"), events, "root")[1] is None
